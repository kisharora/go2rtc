package miss

import (
	"errors"
	"io"
	"net"
	"net/url"
	"testing"
	"time"
)

func TestLocalFirstProfileIsExplicitAndBounded(t *testing.T) {
	host, budget, err := localFirstProfile(url.Values{})
	if err != nil || host != "" || budget != 0 {
		t.Fatal("default enabled local discovery", host, budget, err)
	}
	for _, ms := range []string{"100", "1500", "2000"} {
		host, budget, err = localFirstProfile(url.Values{"local_first_ms": {ms}, "lan_host": {"192.168.1.12"}})
		if err != nil || host != "192.168.1.12" || budget < 100*time.Millisecond || budget > 2*time.Second {
			t.Fatal(host, budget, err)
		}
	}
	for _, q := range []url.Values{
		{"local_first_ms": {"99"}, "lan_host": {"192.168.1.12"}},
		{"local_first_ms": {"2001"}, "lan_host": {"192.168.1.12"}},
		{"local_first_ms": {"1s"}, "lan_host": {"192.168.1.12"}},
		{"local_first_ms": {"1000"}},
		{"local_first_ms": {"1000"}, "lan_host": {"camera.local"}},
		{"local_first_ms": {"1000"}, "lan_host": {"127.0.0.1"}},
		{"local_first_ms": {"1000"}, "lan_host": {"8.8.8.8"}},
		{"local_first_ms": {"1000"}, "lan_host": {"fd00::1"}},
	} {
		if _, _, err = localFirstProfile(q); err == nil {
			t.Fatalf("accepted invalid local profile %v", q)
		}
	}
}

type localAttemptConn struct {
	authTestConn
	closed   bool
	closeErr error
}

func (c *localAttemptConn) Close() error {
	c.closed = true
	if c.socket != nil {
		_ = c.socket.Close()
	}
	return c.closeErr
}

func TestLocalAttemptSharesDeadlineAndClosesBeforeFallback(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	conn := &localAttemptConn{authTestConn: authTestConn{socket: local}}
	var dialDeadline time.Time
	started := time.Now()
	got, report, err := attemptLocal("192.168.1.12", 120*time.Millisecond,
		func(_ string, deadline time.Time) (Conn, error) {
			dialDeadline = deadline
			time.Sleep(40 * time.Millisecond)
			return conn, nil
		},
		func(c Conn, deadline time.Time) error {
			if !deadline.Equal(dialDeadline) {
				t.Error("authentication received a second budget")
			}
			return loginUntil(c, "test", "test", deadline)
		})
	elapsed := time.Since(started)
	var timeout net.Error
	if got != nil || !errors.As(err, &timeout) || !timeout.Timeout() || report.Outcome != "timeout" || !conn.closed {
		t.Fatalf("fallback admitted before timed-out peer closed: got=%v report=%+v closed=%v err=%v", got, report, conn.closed, err)
	}
	if elapsed < 100*time.Millisecond || elapsed > 500*time.Millisecond {
		t.Fatalf("single120ms budget took %s", elapsed)
	}
	// Returning from this helper is the cloud-fallback boundary. The peer must
	// already observe EOF, rather than a queued asynchronous close.
	if err := peer.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	b := make([]byte, 1)
	if _, err := peer.Read(b); err == nil {
		t.Fatal("old local peer remains open")
	}
}

func TestSuccessfulLocalAuthenticationKeepsOwnerAndClearsDeadline(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	conn := &localAttemptConn{authTestConn: authTestConn{socket: local}}
	defer conn.Close()
	go func() { _, _ = peer.Write([]byte(`{"result":"success"}`)) }()
	got, report, err := attemptLocal("192.168.1.12", 80*time.Millisecond,
		func(_ string, _ time.Time) (Conn, error) { return conn, nil },
		func(c Conn, deadline time.Time) error { return loginUntil(c, "test", "test", deadline) })
	if err != nil || got != conn || conn.closed || report.Outcome != "ready" {
		t.Fatal(report, err)
	}
	go func() { time.Sleep(110 * time.Millisecond); _, _ = peer.Write([]byte("media")) }()
	b := make([]byte, 5)
	if _, err := local.Read(b); err != nil {
		t.Fatalf("local authentication deadline leaked into media: %v", err)
	}
}

func TestFailedLocalReleasePreventsCloudFallback(t *testing.T) {
	conn := &localAttemptConn{closeErr: errors.New("release failed")}
	got, report, err := attemptLocal("192.168.1.12", time.Second,
		func(_ string, _ time.Time) (Conn, error) { return conn, nil },
		func(Conn, time.Time) error { return errors.New("authentication failed") })
	var closeFailure localCloseError
	if got != nil || !conn.closed || report.Outcome != "close_failed" || !errors.As(err, &closeFailure) {
		t.Fatalf("unsafe fallback: %+v %v", report, err)
	}
}
