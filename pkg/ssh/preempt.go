// Copyright 2026 The frp Authors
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
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fatedier/frp/pkg/util/log"
)

const (
	takeoverWait = 3 * time.Second
	takeoverPoll = 20 * time.Millisecond
)

// session is one gateway connection that has claimed a subdomain.
type session struct {
	ts        *TunnelServer
	user      string
	subDomain string
	proxyName string
	ended     chan struct{}
}

// subDomainSessions tracks which connection holds which subdomain, so a
// user's own login can end the connection of a preemptible user holding its
// name. Ending the SSH connection, not only the proxy, matters: the gateway's
// virtual client would log in again, and the old connection would go on
// serving requests already routed to it.
type subDomainSessions struct {
	preemptible []string
	// proxyGone reports whether the server has removed a proxy.
	proxyGone func(name string) bool

	mu       sync.Mutex
	sessions map[string]map[*session]struct{}
}

func newSubDomainSessions(preemptible []string) *subDomainSessions {
	if len(preemptible) == 0 {
		return nil
	}
	return &subDomainSessions{
		preemptible: preemptible,
		sessions:    make(map[string]map[*session]struct{}),
	}
}

// claim records that sess registers subDomain. A user asking for its own
// name first ends every connection of a preemptible user holding it, and
// waits until the server has let go of their proxies. Only a user's own name
// is taken over, so no client can take another client's name from a
// preemptible user.
func (m *subDomainSessions) claim(sess *session, subDomain, user, proxyName string) {
	key := strings.ToLower(subDomain)
	var holders []*session
	m.mu.Lock()
	if user != "" && strings.EqualFold(subDomain, user) && !slices.Contains(m.preemptible, user) {
		for s := range m.sessions[key] {
			if slices.Contains(m.preemptible, s.user) {
				holders = append(holders, s)
			}
		}
	}
	sess.user, sess.subDomain, sess.proxyName = user, key, proxyName
	if m.sessions[key] == nil {
		m.sessions[key] = make(map[*session]struct{})
	}
	m.sessions[key][sess] = struct{}{}
	m.mu.Unlock()

	if len(holders) == 0 {
		return
	}
	deadline := time.Now().Add(takeoverWait)
	for _, h := range holders {
		log.Infof("ssh gateway: user [%s] takes subdomain [%s] over from user [%s]", user, subDomain, h.user)
		h.ts.closeConn()
	}
	for _, h := range holders {
		select {
		case <-h.ended:
		case <-time.After(time.Until(deadline)):
		}
		for m.proxyGone != nil && !m.proxyGone(h.proxyName) && time.Now().Before(deadline) {
			time.Sleep(takeoverPoll)
		}
	}
}

// release forgets sess once its connection has ended.
func (m *subDomainSessions) release(sess *session) {
	m.mu.Lock()
	if set := m.sessions[sess.subDomain]; set != nil {
		delete(set, sess)
		if len(set) == 0 {
			delete(m.sessions, sess.subDomain)
		}
	}
	m.mu.Unlock()
	close(sess.ended)
}
