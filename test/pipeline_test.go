package socks5_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AeonDave/go-s5/auth"
	client "github.com/AeonDave/go-s5/client"
	"github.com/AeonDave/go-s5/internal/protocol"
	server "github.com/AeonDave/go-s5/server"

	"github.com/stretchr/testify/require"
)

const pipelineProbe = 150 * time.Millisecond

// writeCounter counts the writes of every connection it dials: each one is a
// message the client could not send before reading the previous reply.
type writeCounter struct{ writes atomic.Int32 }

type countedConn struct {
	net.Conn
	writes *atomic.Int32
}

func (c countedConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(p)
}

func (d *writeCounter) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return countedConn{conn, &d.writes}, nil
}

// requireEcho proves the tunnel carries data to the line echo backend.
func requireEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := conn.Write([]byte("ping\n"))
	require.NoError(t, err)
	reply := make([]byte, 5)
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, "ping\n", string(reply))
}

// accepted returns how many connections a server has taken so far.
func accepted(m *server.CounterMetrics) int { return int(m.Snapshot().Accepted) }

func TestPipeliningSendsOneMessagePerHop(t *testing.T) {
	echo, stopEcho := startTCPEcho(t)
	defer stopEcho()
	creds := auth.StaticCredentials{"alice": "s3cret"}
	first, stopFirst := startSocksServer(t, server.WithCredential(creds))
	defer stopFirst()
	second, stopSecond := startSocksServer(t)
	defer stopSecond()
	chain := []client.Hop{
		{Address: first, Creds: &client.Credentials{Username: "alice", Password: "s3cret"}},
		{Address: second},
	}

	for _, tc := range []struct {
		name   string
		opts   []client.Option
		writes int32
	}{
		{"plain", nil, 3 + 2}, // greeting, credentials, CONNECT; then greeting, CONNECT
		{"pipelined", []client.Option{client.WithPipelining(pipelineProbe)}, 1 + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			counter := &writeCounter{}
			cli := client.New(append(tc.opts, client.WithDialer(counter))...)
			conn, err := cli.DialChain(context.Background(), chain, echo, 0)
			require.NoError(t, err)
			defer func() { _ = conn.Close() }()
			require.Equal(t, tc.writes, counter.writes.Load())
			requireEcho(t, conn)
		})
	}
}

// startOneMessagePerReadProxy runs a SOCKS5 proxy that, like microsocks,
// takes each protocol message from one read and drops whatever else that read
// returned. A pipelined request is lost on it and the client is left waiting.
func startOneMessagePerReadProxy(t *testing.T) (addr string, conns *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	conns = new(atomic.Int32)
	serve := func(conn net.Conn) {
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 1024)
		if _, err := conn.Read(buf); err != nil { // the greeting, and anything sent with it
			return
		}
		if _, err := conn.Write([]byte{protocol.VersionSocks5, protocol.MethodNoAuth}); err != nil {
			return
		}
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		req, err := protocol.ParseRequest(bytes.NewReader(buf[:n]))
		if err != nil {
			return
		}
		target, err := net.Dial("tcp", req.DstAddr.String())
		if err != nil {
			return
		}
		defer func() { _ = target.Close() }()
		reply := protocol.Reply{Version: protocol.VersionSocks5, BndAddr: protocol.AddrSpec{AddrType: protocol.ATYPIPv4, IP: net.IPv4zero}}
		if _, err := conn.Write(reply.Bytes()); err != nil {
			return
		}
		go func() { _, _ = io.Copy(target, conn) }()
		_, _ = io.Copy(conn, target)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go serve(conn)
		}
	}()
	return ln.Addr().String(), conns
}

// A proxy that loses pipelined messages must cost one retry, once.
func TestPipeliningFallsBackOnProxyThatDropsEarlyMessages(t *testing.T) {
	echo, stopEcho := startTCPEcho(t)
	defer stopEcho()
	proxy, conns := startOneMessagePerReadProxy(t)
	cli := client.New(client.WithPipelining(pipelineProbe))
	chain := []client.Hop{{Address: proxy}}

	start := time.Now()
	conn, err := cli.DialChain(context.Background(), chain, echo, 0)
	require.NoError(t, err, "the plain handshake must take over")
	requireEcho(t, conn)
	_ = conn.Close()
	require.EqualValues(t, 2, conns.Load(), "expected the pipelined attempt and one plain retry")
	require.GreaterOrEqual(t, time.Since(start), pipelineProbe)

	conn, err = cli.DialChain(context.Background(), chain, echo, 0)
	require.NoError(t, err)
	requireEcho(t, conn)
	_ = conn.Close()
	require.EqualValues(t, 3, conns.Load(), "the client pipelined again to a proxy known not to cope")
}

// A proxy that answers has understood the pipeline: its refusal is the
// result, not a reason to try again.
func TestPipeliningDoesNotRetryRefusals(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	target := closed.Addr().String()
	require.NoError(t, closed.Close())

	metrics := &server.CounterMetrics{}
	proxy, stop := startSocksServer(t,
		server.WithCredential(auth.StaticCredentials{"alice": "s3cret"}),
		server.WithMetrics(metrics),
	)
	defer stop()
	cli := client.New(client.WithPipelining(pipelineProbe))
	hop := func(password string) []client.Hop {
		return []client.Hop{{Address: proxy, Creds: &client.Credentials{Username: "alice", Password: password}}}
	}

	_, err = cli.DialChain(context.Background(), hop("s3cret"), target, 0)
	require.ErrorContains(t, err, "connection refused")
	require.Equal(t, 1, accepted(metrics))

	_, err = cli.DialChain(context.Background(), hop("wrong"), target, 0)
	require.ErrorIs(t, err, protocol.ErrUserAuthFailed)
	require.Equal(t, 2, accepted(metrics))
}

// Pipelined credentials are offered as the only method. A proxy that does not
// ask for any turns that offer down but accepts the plain one.
func TestPipeliningFallsBackWhenProxyWantsNoCredentials(t *testing.T) {
	echo, stopEcho := startTCPEcho(t)
	defer stopEcho()
	metrics := &server.CounterMetrics{}
	proxy, stop := startSocksServer(t, server.WithMetrics(metrics))
	defer stop()
	cli := client.New(client.WithPipelining(pipelineProbe))
	chain := []client.Hop{{Address: proxy, Creds: &client.Credentials{Username: "alice", Password: "unused"}}}

	conn, err := cli.DialChain(context.Background(), chain, echo, 0)
	require.NoError(t, err)
	requireEcho(t, conn)
	_ = conn.Close()
	require.Equal(t, 2, accepted(metrics))
}

// The probe window applies only until a chain has proven itself: afterwards a
// slow target is waited for like in a plain handshake.
func TestPipeliningWaitsForSlowTargetsOnProvenProxy(t *testing.T) {
	echo, stopEcho := startTCPEcho(t)
	defer stopEcho()
	var slow atomic.Bool
	metrics := &server.CounterMetrics{}
	proxy, stop := startSocksServer(t,
		server.WithMetrics(metrics),
		server.WithDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
			if slow.Load() {
				select {
				case <-time.After(2 * pipelineProbe):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}),
	)
	defer stop()
	cli := client.New(client.WithPipelining(pipelineProbe))
	chain := []client.Hop{{Address: proxy}}

	for _, slowTarget := range []bool{false, true} {
		slow.Store(slowTarget)
		conn, err := cli.DialChain(context.Background(), chain, echo, 0)
		require.NoError(t, err)
		requireEcho(t, conn)
		_ = conn.Close()
	}
	require.Equal(t, 2, accepted(metrics), "a proven proxy was dialed again because its target was slow")

	// Unproven, the same delay is indistinguishable from a lost request.
	fresh := client.New(client.WithPipelining(pipelineProbe))
	conn, err := fresh.DialChain(context.Background(), chain, echo, 0)
	require.NoError(t, err)
	requireEcho(t, conn)
	_ = conn.Close()
	require.Equal(t, 4, accepted(metrics))
}

// What a proxy accepts depends on the greeting, and credentials change it:
// success without them says nothing about the greeting that carries them.
func TestPipeliningLearnsCredentialedChainsSeparately(t *testing.T) {
	echo, stopEcho := startTCPEcho(t)
	defer stopEcho()
	metrics := &server.CounterMetrics{}
	proxy, stop := startSocksServer(t, server.WithMetrics(metrics))
	defer stop()
	cli := client.New(client.WithPipelining(pipelineProbe))
	dial := func(creds *client.Credentials) {
		t.Helper()
		conn, err := cli.DialChain(context.Background(), []client.Hop{{Address: proxy, Creds: creds}}, echo, 0)
		require.NoError(t, err)
		requireEcho(t, conn)
		_ = conn.Close()
	}
	creds := &client.Credentials{Username: "alice", Password: "unused"}

	dial(nil)
	require.Equal(t, 1, accepted(metrics))
	dial(creds) // turned down pipelined, accepted plain
	require.Equal(t, 3, accepted(metrics))
	dial(creds) // remembered
	require.Equal(t, 4, accepted(metrics))
	dial(nil) // still pipelined
	require.Equal(t, 5, accepted(metrics))
}

// switchboard forwards each new connection to one of two backends.
func switchboard(t *testing.T, first, second string) (addr string, useSecond *atomic.Bool) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	useSecond = new(atomic.Bool)
	go func() {
		for {
			near, err := ln.Accept()
			if err != nil {
				return
			}
			backend := first
			if useSecond.Load() {
				backend = second
			}
			far, err := net.Dial("tcp", backend)
			if err != nil {
				_ = near.Close()
				continue
			}
			go func() { _, _ = io.Copy(far, near); _ = far.Close() }()
			go func() { _, _ = io.Copy(near, far); _ = near.Close() }()
		}
	}()
	return ln.Addr().String(), useSecond
}

// An address can come to front a different proxy. A chain that stops coping
// must get its fallback back instead of timing out forever.
func TestPipeliningProbesAgainWhenProvenProxyStopsCoping(t *testing.T) {
	echo, stopEcho := startTCPEcho(t)
	defer stopEcho()
	capable, stop := startSocksServer(t)
	defer stop()
	dropping, conns := startOneMessagePerReadProxy(t)
	proxy, replaced := switchboard(t, capable, dropping)
	cli := client.New(client.WithPipelining(pipelineProbe), client.WithIOTimeout(2*pipelineProbe))
	chain := []client.Hop{{Address: proxy}}

	conn, err := cli.DialChain(context.Background(), chain, echo, 0)
	require.NoError(t, err)
	_ = conn.Close()

	replaced.Store(true)
	_, err = cli.DialChain(context.Background(), chain, echo, 0)
	require.Error(t, err, "a proven chain is not dialed twice")
	require.EqualValues(t, 1, conns.Load())

	conn, err = cli.DialChain(context.Background(), chain, echo, 0)
	require.NoError(t, err, "the next dial must probe again and fall back")
	requireEcho(t, conn)
	_ = conn.Close()
	require.EqualValues(t, 3, conns.Load())
}

// The fallback redials the whole chain when a later hop is the one that
// cannot cope.
func TestPipeliningFallsBackForLaterHop(t *testing.T) {
	echo, stopEcho := startTCPEcho(t)
	defer stopEcho()
	first, stop := startSocksServer(t)
	defer stop()
	second, conns := startOneMessagePerReadProxy(t)
	cli := client.New(client.WithPipelining(pipelineProbe))
	chain := []client.Hop{{Address: first}, {Address: second}}

	for dial, wantConns := range []int32{2, 3} {
		conn, err := cli.DialChain(context.Background(), chain, echo, 0)
		require.NoError(t, err, "dial %d", dial)
		requireEcho(t, conn)
		_ = conn.Close()
		require.Equal(t, wantConns, conns.Load(), "dial %d", dial)
	}
}

// Giving up is the caller's decision: a cancelled dial is not repeated.
func TestPipeliningDoesNotRetryAfterCancellation(t *testing.T) {
	echo, stopEcho := startTCPEcho(t)
	defer stopEcho()
	proxy, conns := startOneMessagePerReadProxy(t)
	cli := client.New(client.WithPipelining(pipelineProbe))
	ctx, cancel := context.WithCancel(context.Background())
	stopTimer := time.AfterFunc(pipelineProbe/3, cancel)
	defer stopTimer.Stop()

	_, err := cli.DialChain(ctx, []client.Hop{{Address: proxy}}, echo, 0)
	require.ErrorIs(t, err, context.Canceled)
	require.EqualValues(t, 1, conns.Load())
}

func TestPipeliningOverTLS(t *testing.T) {
	echo, stopEcho := startTCPEcho(t)
	defer stopEcho()
	metrics := &server.CounterMetrics{}
	srv := server.New(server.WithCredential(auth.StaticCredentials{"alice": "s3cret"}), server.WithMetrics(metrics))
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{selfSignedTLS(t)}})
	require.NoError(t, err)
	served := make(chan struct{})
	go func() { defer close(served); _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close(); <-served }()

	cli := client.New(client.WithPipelining(pipelineProbe))
	chain := []client.Hop{{
		Address:   ln.Addr().String(),
		Creds:     &client.Credentials{Username: "alice", Password: "s3cret"},
		TLSConfig: &tls.Config{InsecureSkipVerify: true},
	}}
	conn, err := cli.DialChain(context.Background(), chain, echo, 0)
	require.NoError(t, err)
	requireEcho(t, conn)
	_ = conn.Close()
	require.Equal(t, 1, accepted(metrics))
}
