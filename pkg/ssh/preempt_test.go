package ssh

import (
	"io"
	"net"
	"testing"
	"time"
)

// openSession claims subDomain for user on a pipe; the session is released
// once its connection is closed, as handleConn does when Run returns.
func openSession(t *testing.T, m *subDomainSessions, subDomain, user string) *session {
	t.Helper()
	server, client := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	sess := &session{ts: &TunnelServer{underlyingConn: server}, ended: make(chan struct{})}
	go func() {
		_, _ = io.Copy(io.Discard, client)
		m.release(sess)
	}()
	m.claim(sess, subDomain, user, user+"."+subDomain)
	return sess
}

func ended(sess *session) bool {
	select {
	case <-sess.ended:
		return true
	case <-time.After(100 * time.Millisecond):
		return false
	}
}

func newTestSessions() *subDomainSessions {
	m := newSubDomainSessions([]string{"bridge"})
	m.proxyGone = func(string) bool { return true }
	return m
}

func TestOwnLoginEndsPreemptibleHolder(t *testing.T) {
	m := newTestSessions()
	bridge := openSession(t, m, "cube1", "bridge")
	cube := openSession(t, m, "CUBE1", "cube1")
	if !ended(bridge) {
		t.Fatal("the bridge's connection is still open")
	}
	if ended(cube) {
		t.Fatal("the cube's own connection was ended")
	}
}

func TestPreemptibleUserDoesNotTakeOver(t *testing.T) {
	m := newTestSessions()
	cube := openSession(t, m, "cube1", "cube1")
	openSession(t, m, "cube1", "bridge")
	if ended(cube) {
		t.Fatal("the bridge ended the cube's connection")
	}
}

func TestOtherUserDoesNotTakeOver(t *testing.T) {
	m := newTestSessions()
	bridge := openSession(t, m, "cube1", "bridge")
	openSession(t, m, "cube1", "cube2")
	if ended(bridge) {
		t.Fatal("another user's login ended the bridge's connection")
	}
}

func TestPreemptibleUsersDoNotTakeOverFromEachOther(t *testing.T) {
	m := newSubDomainSessions([]string{"bridge", "cube1"})
	m.proxyGone = func(string) bool { return true }
	bridge := openSession(t, m, "cube1", "bridge")
	openSession(t, m, "cube1", "cube1")
	if ended(bridge) {
		t.Fatal("one preemptible user ended another's connection")
	}
}

func TestTakeoverWaitsForTheProxyToGo(t *testing.T) {
	m := newSubDomainSessions([]string{"bridge"})
	gone := make(chan struct{})
	m.proxyGone = func(name string) bool {
		select {
		case <-gone:
			return true
		default:
			return false
		}
	}
	openSession(t, m, "cube1", "bridge")
	time.AfterFunc(200*time.Millisecond, func() { close(gone) })
	start := time.Now()
	openSession(t, m, "cube1", "cube1")
	if waited := time.Since(start); waited < 150*time.Millisecond || waited > takeoverWait {
		t.Fatalf("claim returned after %v", waited)
	}
}

func TestNoPreemptibleUsersTracksNothing(t *testing.T) {
	if newSubDomainSessions(nil) != nil {
		t.Fatal("sessions tracked without preemptible users")
	}
}
