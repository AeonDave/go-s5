package tcp

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

func TestRelayCancellationDoesNotRefreshAfterInterrupt(t *testing.T) {
	left, _ := relayPipe(t)
	right, _ := relayPipe(t)
	dst := &relayInterruptConn{Conn: right, interrupted: make(chan struct{})}
	started := make(chan struct{})
	src := &relayReadConn{Conn: left, read: func(p []byte) (int, error) {
		close(started)
		<-dst.interrupted
		// Simulate a successful read whose result races with cancellation.
		return copy(p, "data"), nil
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s := relayStream(t, src)
	done := make(chan error, 1)
	go func() { done <- s.Relay(ctx, dst) }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("relay did not start reading")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Relay = %v, want context.Canceled", err)
		}
		if dst.refreshed || dst.wrote {
			t.Fatalf("after interrupt: refreshed write deadline = %v, wrote = %v; want neither", dst.refreshed, dst.wrote)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Relay did not return after cancellation")
	}
}

func TestRelayReadTimeout(t *testing.T) {
	for _, activity := range []time.Duration{time.Second, 0} {
		t.Run(activity.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				left, _ := relayPipe(t)
				right, _ := relayPipe(t)
				start := time.Now()
				if activity == 0 {
					if err := left.SetReadDeadline(start.Add(time.Second)); err != nil {
						t.Fatal(err)
					}
				}
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				reads := 0
				src := &relayReadConn{Conn: left, read: func(p []byte) (int, error) {
					reads++
					if reads > 1 {
						return 0, errors.New("retried a timed-out read")
					}
					return left.Read(p)
				}}
				s := relayStream(t, src, WithRelayActivityTimeout(activity))
				if err := s.Relay(ctx, right); !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("Relay = %v, want I/O deadline exceeded", err)
				}
				if elapsed := time.Since(start); elapsed != time.Second {
					t.Fatalf("Relay took %v, want 1s", elapsed)
				}
			})
		})
	}
}

func TestRelayHalfClosesAfterForwardingEOFData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		left, leftPeer := relayPipe(t)
		right, rightPeer := relayPipe(t)
		// Forward data and EOF from the same Read; reverse traffic still uses the pipe.
		src := &relayReadConn{Conn: left, read: func(p []byte) (int, error) {
			return copy(p, "last"), io.EOF
		}}
		dst := &relayHalfCloseConn{Conn: right, writeClosed: make(chan struct{})}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		deadline, _ := ctx.Deadline()
		for _, conn := range []net.Conn{leftPeer, rightPeer} {
			if err := conn.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
		}
		s := relayStream(t, src, WithRelayActivityTimeout(0))
		done := make(chan error, 1)
		go func() { done <- s.Relay(ctx, dst) }()
		buf := make([]byte, len("last"))
		if _, err := io.ReadFull(rightPeer, buf); err != nil || string(buf) != "last" {
			t.Fatalf("forwarded data = %q, err = %v", buf, err)
		}
		select {
		case <-dst.writeClosed:
		case <-done:
			t.Fatal("Relay returned before half-closing the destination")
		case <-time.After(time.Second):
			t.Fatal("EOF did not half-close the destination")
		}
		go func() { _, _ = rightPeer.Write([]byte("back")) }()
		if _, err := io.ReadFull(leftPeer, buf); err != nil || string(buf) != "back" {
			t.Fatalf("reverse data = %q, err = %v", buf, err)
		}
		_ = rightPeer.Close()
		if err := <-done; err != nil {
			t.Fatalf("Relay = %v, want nil after EOF in both directions", err)
		}
	})
}

func TestWriteAllRejectsZeroProgress(t *testing.T) {
	var writes int
	conn := &relayWriteConn{write: func([]byte) (int, error) {
		writes++
		if writes == 1 {
			return 0, nil
		}
		return 0, errors.New("retried a zero-progress write")
	}}
	if err := relayStream(t, conn).WriteAll([]byte("data")); !errors.Is(err, io.ErrShortWrite) || writes != 1 {
		t.Fatalf("WriteAll = %v after %d writes, want io.ErrShortWrite after one write", err, writes)
	}
}

func relayStream(t *testing.T, conn net.Conn, opts ...Option) *Stream {
	t.Helper()
	s, err := NewStream(conn, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func relayPipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return a, b
}

type relayReadConn struct {
	net.Conn
	read func([]byte) (int, error)
}

func (c *relayReadConn) Read(p []byte) (int, error) { return c.read(p) }

type relayWriteConn struct {
	net.Conn
	write func([]byte) (int, error)
}

func (c *relayWriteConn) Write(p []byte) (int, error) { return c.write(p) }

type relayInterruptConn struct {
	net.Conn
	interrupted chan struct{}
	refreshed   bool
	wrote       bool
}

func (c *relayInterruptConn) SetDeadline(d time.Time) error {
	err := c.Conn.SetDeadline(d)
	close(c.interrupted)
	return err
}

func (c *relayInterruptConn) SetWriteDeadline(d time.Time) error {
	c.refreshed = true
	return c.Conn.SetWriteDeadline(d)
}

func (c *relayInterruptConn) Write([]byte) (int, error) {
	c.wrote = true
	return 0, io.ErrClosedPipe
}

type relayHalfCloseConn struct {
	net.Conn
	writeClosed chan struct{}
}

func (c *relayHalfCloseConn) CloseWrite() error {
	close(c.writeClosed)
	return nil
}

// A destination that cannot half-close never tells its far side about EOF.
// With no activity timeout by default the relay must end by itself.
func TestRelayEndsWhenDestinationCannotHalfClose(t *testing.T) {
	left, leftPeer := net.Pipe()
	right, rightPeer := net.Pipe()
	defer func() { _ = rightPeer.Close() }()
	done := make(chan error, 1)
	go func() { done <- relayStream(t, left).Relay(context.Background(), right) }()
	_ = leftPeer.Close() // EOF for stream->peer; net.Pipe has no CloseWrite
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Relay = %v, want nil after a clean EOF", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Relay is still waiting for a peer that cannot learn of the EOF")
	}
}
