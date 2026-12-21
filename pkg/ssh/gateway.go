// Copyright 2023 The frp Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ssh

import (
	"context"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/transport"
	"github.com/fatedier/frp/pkg/util/log"
	netpkg "github.com/fatedier/frp/pkg/util/net"
)

// KeyLookup is an authorized-keys backend: Postgres (AuthorizedKeysDB) or
// DynamoDB (AuthorizedKeysDynamo).
type KeyLookup interface {
	LookupUser(ctx context.Context, pubKeyBlob []byte) (user string, found bool, err error)
	Close()
}

type Gateway struct {
	bindPort int
	ln       net.Listener

	peerServerListener *netpkg.InternalListener

	sshConfig *ssh.ServerConfig
	authDB    KeyLookup

	tunnelOpts TunnelServerOptions
	subDomains *subDomainSessions

	// handshakes holds a token per handshake in progress; nil means no cap.
	handshakes chan struct{}
	refused    atomic.Int64
	done       chan struct{}
	closeOnce  sync.Once
}

// handshakesPerCPU sizes the default cap. A handshake spends most of its time
// waiting for the client, so the cap must cover the round trips, not only the
// key exchange (RSA 4096: about 7 ms of CPU per signature on Graviton 3).
const handshakesPerCPU = 64

// refusedLogInterval is how often refused connections are summarized: one
// log line per connection would flood the log in a reconnect storm.
const refusedLogInterval = 10 * time.Second

func NewGateway(
	cfg v1.SSHTunnelGateway, bindAddr string,
	peerServerListener *netpkg.InternalListener,
) (*Gateway, error) {
	sshConfig := &ssh.ServerConfig{}

	// privateKey
	var (
		privateKeyBytes []byte
		err             error
	)
	if cfg.PrivateKeyFile != "" {
		privateKeyBytes, err = os.ReadFile(cfg.PrivateKeyFile)
	} else {
		if cfg.AutoGenPrivateKeyPath != "" {
			privateKeyBytes, _ = os.ReadFile(cfg.AutoGenPrivateKeyPath)
		}
		if len(privateKeyBytes) == 0 {
			privateKeyBytes, err = transport.NewRandomPrivateKey()
			if err == nil && cfg.AutoGenPrivateKeyPath != "" {
				err = os.WriteFile(cfg.AutoGenPrivateKeyPath, privateKeyBytes, 0o600)
			}
		}
	}
	if err != nil {
		return nil, err
	}
	privateKey, err := ssh.ParsePrivateKey(privateKeyBytes)
	if err != nil {
		return nil, err
	}
	sshConfig.AddHostKey(privateKey)

	var authDB KeyLookup
	switch {
	case cfg.AuthorizedKeysDB != nil && cfg.AuthorizedKeysDB.DSN != "":
		authDB, err = NewAuthorizedKeysDB(context.Background(), *cfg.AuthorizedKeysDB)
	case cfg.AuthorizedKeysDynamoDB != nil:
		authDB, err = NewAuthorizedKeysDynamo(context.Background(), *cfg.AuthorizedKeysDynamoDB)
	}
	if err != nil {
		return nil, fmt.Errorf("init authorized keys db: %w", err)
	}
	sshConfig.NoClientAuth = authDB == nil && cfg.AuthorizedKeysFile == ""

	sshConfig.PublicKeyCallback = func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		user, err := lookupUser(context.Background(), cfg.AuthorizedKeysFile, authDB, key)
		if err != nil {
			return nil, err
		}
		if user == "" {
			return nil, fmt.Errorf("unknown public key for remoteAddr %q", conn.RemoteAddr())
		}
		return &ssh.Permissions{
			Extensions: map[string]string{"user": user},
		}, nil
	}

	ln, err := net.Listen("tcp", net.JoinHostPort(bindAddr, strconv.Itoa(cfg.BindPort)))
	if err != nil {
		if authDB != nil {
			authDB.Close()
		}
		return nil, err
	}
	return &Gateway{
		bindPort:           cfg.BindPort,
		ln:                 ln,
		peerServerListener: peerServerListener,
		sshConfig:          sshConfig,
		authDB:             authDB,
		tunnelOpts: TunnelServerOptions{
			HeartbeatInterval:     time.Duration(cfg.HeartbeatInterval) * time.Second,
			HeartbeatCountMax:     cfg.HeartbeatCountMax,
			HandshakeTimeout:      time.Duration(cfg.HandshakeTimeout) * time.Second,
			ForwardRequestTimeout: time.Duration(cfg.ForwardRequestTimeout) * time.Second,
		},
		handshakes: newHandshakeLimit(cfg.MaxConcurrentHandshakes),
		subDomains: newSubDomainSessions(cfg.PreemptibleUsers),
		done:       make(chan struct{}),
	}, nil
}

// newHandshakeLimit returns the token channel for a cap of limit handshakes:
// zero means handshakesPerCPU per CPU, a negative value no cap (nil).
// SetProxyGone tells the gateway how to find out that the server has removed
// a proxy, which a login taking over a subdomain waits for. Call it before
// Run.
func (g *Gateway) SetProxyGone(fn func(name string) bool) {
	if g.subDomains != nil {
		g.subDomains.proxyGone = fn
	}
}

func newHandshakeLimit(limit int) chan struct{} {
	if limit < 0 {
		return nil
	}
	if limit == 0 {
		limit = handshakesPerCPU * runtime.GOMAXPROCS(0)
	}
	log.Infof("ssh gateway: at most %d concurrent handshakes", limit)
	return make(chan struct{}, limit)
}

func (g *Gateway) Run() {
	if g.handshakes != nil {
		go g.logRefused()
	}
	for {
		conn, err := g.ln.Accept()
		if err != nil {
			return
		}
		if !g.tryStartHandshake() {
			g.refused.Add(1)
			conn.Close()
			continue
		}
		go g.handleConn(conn)
	}
}

func (g *Gateway) tryStartHandshake() bool {
	if g.handshakes == nil {
		return true
	}
	select {
	case g.handshakes <- struct{}{}:
		return true
	default:
		return false
	}
}

func (g *Gateway) endHandshake() {
	if g.handshakes != nil {
		<-g.handshakes
	}
}

func (g *Gateway) logRefused() {
	tk := time.NewTicker(refusedLogInterval)
	defer tk.Stop()
	for {
		select {
		case <-tk.C:
			if n := g.refused.Swap(0); n > 0 {
				log.Warnf("ssh gateway: refused %d connections in %s, %d handshakes in progress already",
					n, refusedLogInterval, cap(g.handshakes))
			}
		case <-g.done:
			return
		}
	}
}

func (g *Gateway) Close() error {
	g.closeOnce.Do(func() { close(g.done) })
	err := g.ln.Close()
	if g.authDB != nil {
		g.authDB.Close()
	}
	return err
}

func (g *Gateway) handleConn(conn net.Conn) {
	defer conn.Close()

	opts := g.tunnelOpts
	opts.OnHandshakeDone = sync.OnceFunc(g.endHandshake)
	ts, err := NewTunnelServer(conn, g.sshConfig, g.peerServerListener, opts)
	if err != nil {
		opts.OnHandshakeDone()
		return
	}
	if g.subDomains != nil {
		sess := &session{ts: ts, ended: make(chan struct{})}
		ts.opts.Claim = func(subDomain, user, proxyName string) {
			g.subDomains.claim(sess, subDomain, user, proxyName)
		}
		defer g.subDomains.release(sess)
	}
	if err := ts.Run(); err != nil {
		log.Errorf("ssh tunnel server run error: %v", err)
	}
}

// lookupUser returns the user a public key logs in as, or "" for an unknown key.
// The authorized keys file is asked first, so a few fixed keys can sit next to
// a database. An unreadable file only fails the login when there is no
// database to fall back to.
func lookupUser(ctx context.Context, file string, db KeyLookup, key ssh.PublicKey) (string, error) {
	blob := key.Marshal()
	if file != "" {
		keys, err := loadAuthorizedKeysFromFile(file)
		switch {
		case err == nil:
			if user, ok := keys[string(blob)]; ok {
				return user, nil
			}
		case db == nil:
			log.Errorf("load authorized keys file error: %v", err)
			return "", fmt.Errorf("internal error")
		default:
			log.Warnf("load authorized keys file error, asking the database only: %v", err)
		}
	}
	if db == nil {
		return "", nil
	}
	user, ok, err := db.LookupUser(ctx, blob)
	if err != nil {
		log.Errorf("authorized keys db lookup error: %v", err)
		return "", fmt.Errorf("internal error")
	}
	if !ok {
		return "", nil
	}
	return user, nil
}

func loadAuthorizedKeysFromFile(path string) (map[string]string, error) {
	authorizedKeysMap := make(map[string]string) // value is username
	authorizedKeysBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	for len(authorizedKeysBytes) > 0 {
		pubKey, comment, _, rest, err := ssh.ParseAuthorizedKey(authorizedKeysBytes)
		if err != nil {
			return nil, err
		}

		authorizedKeysMap[string(pubKey.Marshal())] = strings.TrimSpace(comment)
		authorizedKeysBytes = rest
	}
	return authorizedKeysMap, nil
}
