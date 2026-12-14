package compare

import (
	"bytes"
	"errors"
	"io"
	"net"
	"runtime"
	"testing"
	"time"
)

// TestSmoke checks, for every target, that the shared client works end to end
// (CONNECT echo, UDP ASSOCIATE echo where supported) and that stopping a
// server and its backends releases every goroutine started for the run. It is
// not run by the benchmark command (-run '^$'); use `go test -run Smoke`.
func TestSmoke(t *testing.T) {
	for _, tg := range targets() {
		t.Run(tg.name, func(t *testing.T) {
			settleGoroutines()
			before := runtime.NumGoroutine()
			t.Run("body", func(t *testing.T) { smokeBody(t, tg) })
			// The other servers offer nothing to wait on: give goroutines that
			// are already exiting time to do so before calling it a leak.
			for deadline := time.Now().Add(2 * time.Second); runtime.NumGoroutine() > before && time.Now().Before(deadline); {
				time.Sleep(time.Millisecond)
			}
			if after := runtime.NumGoroutine(); after > before {
				buf := make([]byte, 1<<16)
				buf = buf[:runtime.Stack(buf, true)]
				t.Errorf("goroutines leaked: %d before, %d after\n%s", before, after, buf)
			}
		})
	}
}

func smokeBody(t *testing.T, tg target) {
	echo := startBackend(t, echoHandler)
	s := startSession(t, tg)
	var h handshaker
	payload := []byte("ping")
	conn, err := s.dial(&h, echo.addr, payload)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("CONNECT echo = %q, %v", got, err)
	}
	_ = conn.Close()

	if s.direct {
		return
	}
	udp := startUDPEcho(t)
	ctrl, err := net.Dial("tcp", s.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ctrl.Close() }()
	relay, err := h.associate(ctrl)
	var re *replyError
	if errors.As(err, &re) {
		t.Logf("no UDP ASSOCIATE: %v", err)
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	sock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sock.Close() }()
	out := append(appendUDPHeader(nil, udp.addr), payload...)
	if err := sock.SetDeadline(time.Now().Add(udpTimeout)); err != nil {
		t.Fatal(err)
	}
	if _, err := sock.WriteToUDPAddrPort(out, relay); err != nil {
		t.Fatal(err)
	}
	in := make([]byte, 2048)
	n, _, err := sock.ReadFromUDPAddrPort(in)
	if err != nil {
		t.Fatalf("no UDP reply: %v", err)
	}
	data, err := udpPayload(in[:n])
	if err != nil || !bytes.Equal(data, payload) {
		t.Fatalf("UDP echo = %q, %v", data, err)
	}
}
