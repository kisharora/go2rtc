package miss

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"time"
)

// LocalAttempt is diagnostic metadata, never a credential or camera address.
type LocalAttempt struct {
	Attempted bool
	Outcome   string
	ElapsedMs int64
}

func localFirstProfile(q url.Values) (string, time.Duration, error) {
	value := q.Get("local_first_ms")
	if value == "" {
		return "", 0, nil
	}
	ms, err := strconv.Atoi(value)
	if err != nil || ms < 100 || ms > 2000 {
		return "", 0, errors.New("miss: local_first_ms must be between 100 and 2000")
	}
	ip, err := netip.ParseAddr(q.Get("lan_host"))
	if err != nil || !ip.Is4() || !ip.IsPrivate() {
		return "", 0, errors.New("miss: local-first needs a literal private IPv4 camera address")
	}
	return ip.String(), time.Duration(ms) * time.Millisecond, nil
}

type localCloseError struct{ error }

// One native owner tries LAN, then closes that exact peer before cloud-assisted
// discovery. An auth failure consumes the remainder of the same LAN budget.
func attemptLocal(host string, budget time.Duration,
	dial func(string, time.Time) (Conn, error),
	authenticate func(Conn, time.Time) error) (Conn, LocalAttempt, error) {
	start := time.Now()
	deadline := start.Add(budget)
	report := LocalAttempt{Attempted: true, Outcome: "transport_error"}
	conn, err := dial(host, deadline)
	if err == nil {
		err = authenticate(conn, deadline)
		report.Outcome = "authentication_error"
	}
	if err == nil {
		report.Outcome = "ready"
		report.ElapsedMs = time.Since(start).Milliseconds()
		return conn, report, nil
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		report.Outcome = "timeout"
	}
	if conn != nil {
		if closeErr := conn.Close(); closeErr != nil {
			report.Outcome = "close_failed"
			report.ElapsedMs = time.Since(start).Milliseconds()
			return nil, report, localCloseError{fmt.Errorf("miss: local peer release failed: %w", closeErr)}
		}
	}
	report.ElapsedMs = time.Since(start).Milliseconds()
	return nil, report, err
}
