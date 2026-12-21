package features

import (
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/onsi/ginkgo/v2"

	"github.com/fatedier/frp/test/e2e/framework"
	"github.com/fatedier/frp/test/e2e/framework/consts"
	"github.com/fatedier/frp/test/e2e/mock/server/httpserver"
	"github.com/fatedier/frp/test/e2e/pkg/request"
	"github.com/fatedier/frp/test/e2e/pkg/ssh"
)

var _ = ginkgo.Describe("[Feature: SSH Tunnel preemptible users]", func() {
	f := framework.NewDefaultFramework()

	var vhostPort, sshPort int

	// startServer runs frps with the gateway; preemptible is the TOML value
	// of preemptibleUsers, or "" to leave it unset.
	startServer := func(preemptible string) {
		sshPort = f.AllocPort()
		vhostPort = f.AllocPort()
		serverConf := consts.DefaultServerConfig + fmt.Sprintf(`
		subDomainHost = "example.com"
		vhostHTTPPort = %d
		sshTunnelGateway.bindPort = %d
		`, vhostPort, sshPort)
		if preemptible != "" {
			serverConf += fmt.Sprintf("sshTunnelGateway.preemptibleUsers = %s\n", preemptible)
		}
		f.RunProcesses(serverConf, nil)
		framework.ExpectNoError(framework.WaitForTCPReady(net.JoinHostPort("127.0.0.1", strconv.Itoa(sshPort)), 5*time.Second))
	}

	// login opens a tunnel for user on subdomain "cube1" to a local server
	// that answers with the user's name.
	login := func(user string) *ssh.TunnelClient {
		localPort := f.AllocPort()
		f.RunServer("", httpserver.New(
			httpserver.WithBindPort(localPort),
			httpserver.WithResponse([]byte(user)),
		))
		tc := ssh.NewTunnelClient(
			fmt.Sprintf("127.0.0.1:%d", localPort),
			fmt.Sprintf("127.0.0.1:%d", sshPort),
			fmt.Sprintf("http --user %s -n cube1 --sd cube1", user),
		)
		framework.ExpectNoError(tc.Start())
		time.Sleep(time.Second)
		return tc
	}

	expectServedBy := func(user string) {
		framework.NewRequestExpect(f).Port(vhostPort).
			RequestModify(func(r *request.Request) {
				r.HTTP().HTTPHost("cube1.example.com")
			}).
			ExpectResp([]byte(user)).
			Ensure()
	}

	ginkgo.It("own login takes the subdomain over from a preemptible user", func() {
		startServer(`["bridge"]`)
		bridge := login("bridge")
		defer bridge.Close()
		expectServedBy("bridge")

		cube := login("cube1")
		defer cube.Close()
		expectServedBy("cube1")
		select {
		case <-bridge.Closed():
		case <-time.After(5 * time.Second):
			framework.Failf("the bridge's SSH connection is still open")
		}
	})

	ginkgo.It("preemptible user does not take the subdomain back", func() {
		startServer(`["bridge"]`)
		cube := login("cube1")
		defer cube.Close()

		bridge := login("bridge")
		defer bridge.Close()
		expectServedBy("cube1")
	})

	ginkgo.It("another user's login does not take the subdomain over", func() {
		startServer(`["bridge"]`)
		bridge := login("bridge")
		defer bridge.Close()

		other := login("cube2")
		defer other.Close()
		expectServedBy("bridge")
	})

	ginkgo.It("without preemptible users the holder keeps the subdomain", func() {
		startServer("")
		bridge := login("bridge")
		defer bridge.Close()

		cube := login("cube1")
		defer cube.Close()
		expectServedBy("bridge")
	})
})
