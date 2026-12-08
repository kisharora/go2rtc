package rtsp

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestRTSPHandlerClosesSocketsOnDescribeFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	closedCh := make(chan error, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				r := bufio.NewReader(conn)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						closedCh <- err
						return
					}
					if line == "\r\n" {
						_, _ = io.WriteString(conn, "RTSP/1.0 501 Not Implemented\r\nCSeq: 1\r\n\r\n")
					}
					if strings.HasPrefix(line, "TEARDOWN") {
						return
					}
				}
			}(c)
		}
	}()

	_, err = rtspHandler("rtsp://" + ln.Addr().String() + "/cam#backchannel=1")
	if err == nil {
		t.Fatal("expected Describe error")
	}

	// Both the initial backchannel dial and fallback dial sockets must be closed.
	for i := 0; i < 2; i++ {
		select {
		case readErr := <-closedCh:
			if readErr != io.EOF {
				t.Fatalf("socket %d closed with %v, want io.EOF", i, readErr)
			}
		case <-time.After(time.Second):
			t.Fatalf("accepted RTSP socket %d remained open after Describe failure", i)
		}
	}
}
