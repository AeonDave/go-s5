package socks5_test

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/AeonDave/go-s5/handler"
	"github.com/AeonDave/go-s5/protocol"
	"github.com/AeonDave/go-s5/server"
	"github.com/stretchr/testify/require"
)

func serveLocal(t *testing.T, ctx context.Context, srv *server.Server) (string, <-chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- srv.ServeContext(ctx, ln) }()
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })
	return ln.Addr().String(), done
}

func awaitServe(t *testing.T, done <-chan error, want error) {
	t.Helper()
	select {
	case err := <-done:
		require.ErrorIs(t, err, want)
	case <-time.After(2 * time.Second):
		t.Fatal("ServeContext did not return")
	}
}

func TestCloseAfterShutdownTimeout(t *testing.T) {
	srv := server.New()
	addr, done := serveLocal(t, t.Context(), srv)
	c, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer c.Close()
	handshakeNoAuth(t, c)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, srv.Shutdown(ctx), context.Canceled)
	awaitServe(t, done, server.ErrServerClosed)
	require.NoError(t, srv.Close())
	require.NoError(t, c.SetReadDeadline(time.Now().Add(time.Second)))
	_, err = c.Read(make([]byte, 1))
	require.Error(t, err)
	var ne net.Error
	require.False(t, errors.As(err, &ne) && ne.Timeout(), "Close lost track of the live connection")
}

func TestBaseContextPreservesServeCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	srv := server.New(server.WithBaseContext(func(net.Listener) context.Context { return context.Background() }))
	addr, done := serveLocal(t, ctx, srv)
	c, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer c.Close()
	handshakeNoAuth(t, c)
	cancel()
	awaitServe(t, done, context.Canceled)
}

func TestConnectionCapIsSharedAcrossListeners(t *testing.T) {
	entered, release := make(chan struct{}, 2), make(chan struct{})
	srv := server.New(server.WithMaxConnections(1), server.WithConnState(func(_ net.Conn, state server.ConnState) {
		if state == server.StateNew {
			entered <- struct{}{}
			<-release
		}
	}))
	defer close(release)
	first, _ := serveLocal(t, t.Context(), srv)
	second, _ := serveLocal(t, t.Context(), srv)
	c1, err := net.Dial("tcp", first)
	require.NoError(t, err)
	defer c1.Close()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first connection not admitted")
	}
	c2, err := net.Dial("tcp", second)
	require.NoError(t, err)
	defer c2.Close()
	require.NoError(t, c2.SetReadDeadline(time.Now().Add(time.Second)))
	_, err = c2.Read(make([]byte, 1))
	require.Error(t, err)
	var ne net.Error
	require.False(t, errors.As(err, &ne) && ne.Timeout(), "second listener exceeded cap while StateNew blocked")
}

// If the client half-closes first, closing its socket again cannot unblock a
// relay still waiting for the upstream to send its response.
func TestCloseInterruptsHalfClosedTunnel(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer backend.Close()
	srv := server.New()
	addr, done := serveLocal(t, t.Context(), srv)
	c := connectThrough(t, addr, backend.Addr().String())
	defer c.Close()
	peer, err := backend.Accept()
	require.NoError(t, err)
	defer peer.Close()
	require.NoError(t, c.(*net.TCPConn).CloseWrite())
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(time.Second)))
	_, err = peer.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
	require.NoError(t, srv.Close())
	awaitServe(t, done, server.ErrServerClosed)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	require.NoError(t, srv.Shutdown(ctx))
}

type independentRule struct{}

func (independentRule) Allow(context.Context, *handler.Request) (context.Context, bool) {
	return context.Background(), true
}

func TestCloseInterruptsBindAccept(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []server.Option
	}{
		{"default", nil},
		{"replaced connection context", []server.Option{server.WithConnContext(func(context.Context, net.Conn) context.Context { return context.Background() })}},
		{"replaced rule context", []server.Option{server.WithRule(independentRule{})}},
	} {
		t.Run(tc.name, func(t *testing.T) { checkBindCancellation(t, server.New(tc.opts...)) })
	}
}

func checkBindCancellation(t *testing.T, srv *server.Server) {
	t.Helper()
	addr, done := serveLocal(t, t.Context(), srv)
	c, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer c.Close()
	handshakeNoAuth(t, c)
	require.NoError(t, c.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = c.Write([]byte{5, protocol.CommandBind, 0, protocol.ATYPIPv4, 127, 0, 0, 1, 0, 0})
	require.NoError(t, err)
	rep, err := protocol.ParseReply(c)
	require.NoError(t, err)
	require.Equal(t, protocol.RepSuccess, rep.Response)
	require.NoError(t, srv.Close())
	awaitServe(t, done, server.ErrServerClosed)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	require.NoError(t, srv.Shutdown(ctx), "BIND still waiting for a peer")
}

func TestCanceledServeConn(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c, peer := net.Pipe()
	defer peer.Close()
	require.ErrorIs(t, server.New().ServeConnContext(ctx, c), context.Canceled)
}

type queuedPool chan func()

func (p queuedPool) Submit(f func()) error { p <- f; return nil }

func TestCloseInterruptsQueuedHandshake(t *testing.T) {
	pool := make(queuedPool, 1)
	srv := server.New(server.WithGPool(pool))
	addr, done := serveLocal(t, t.Context(), srv)
	c, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer c.Close()
	select {
	case job := <-pool:
		defer job()
	case <-time.After(time.Second):
		t.Fatal("missing connection job")
	}
	require.NoError(t, srv.Close())
	awaitServe(t, done, server.ErrServerClosed)
	require.NoError(t, c.SetReadDeadline(time.Now().Add(time.Second)))
	_, err = c.Read(make([]byte, 1))
	require.Error(t, err)
	var ne net.Error
	require.False(t, errors.As(err, &ne) && ne.Timeout(), "queued connection still open")
}

type exhaustedListener struct{ net.Listener }

func (l *exhaustedListener) Accept() (net.Conn, error) {
	return nil, &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE}
}

func TestAcceptResourceExhaustionIsCancelable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- server.New().ServeContext(ctx, &exhaustedListener{ln}) }()
	awaitServe(t, done, context.DeadlineExceeded)
}
