package socks5_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/AeonDave/go-s5/auth"
	client "github.com/AeonDave/go-s5/client"
	cudp "github.com/AeonDave/go-s5/client/udp"
	server "github.com/AeonDave/go-s5/server"

	"github.com/stretchr/testify/require"
)

func TestParseHop(t *testing.T) {
	hop, err := client.ParseHop("socks5://alice:s3cret@proxy.example")
	require.NoError(t, err)
	require.Equal(t, "proxy.example:1080", hop.Address)
	require.Equal(t, &client.Credentials{Username: "alice", Password: "s3cret"}, hop.Creds)

	hop, err = client.ParseHop("socks5h://[::1]:9050")
	require.NoError(t, err)
	require.Equal(t, "[::1]:9050", hop.Address)
	require.Nil(t, hop.Creds)

	for _, bad := range []string{"http://proxy.example:8080", "socks5://", "proxy.example:1080", "socks5://%zz"} {
		_, err = client.ParseHop(bad)
		require.Error(t, err, bad)
	}
	_, err = client.NewDialer()
	require.Error(t, err)
}

// The Dialer must be a drop-in dial function for net/http, authenticating
// with the credentials carried by the proxy URL.
func TestDialerCarriesHTTPThroughProxy(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "through proxy")
	}))
	defer backend.Close()

	metrics := &server.CounterMetrics{}
	socksAddr, stop := startSocksServer(t,
		server.WithCredential(auth.StaticCredentials{"alice": "s3cret"}),
		server.WithMetrics(metrics),
	)
	defer stop()

	dialer, err := client.NewDialer("socks5://alice:s3cret@" + socksAddr)
	require.NoError(t, err)
	transport := &http.Transport{DialContext: dialer.DialContext}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport, Timeout: 5 * time.Second}

	resp, err := httpClient.Get(backend.URL)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, "through proxy", string(body))
	require.EqualValues(t, 1, metrics.Snapshot().Requests)

	wrong, err := client.NewDialer("socks5://alice:wrong@" + socksAddr)
	require.NoError(t, err)
	_, err = wrong.Dial("tcp", backend.Listener.Addr().String())
	require.Error(t, err)
	_, err = dialer.Dial("unix", "/tmp/socket")
	require.ErrorIs(t, err, net.UnknownNetworkError("unix"))
}

func TestDialerUDP(t *testing.T) {
	echoAddr, stopEcho := startUDPEcho(t)
	defer stopEcho()
	socksAddr, stop := startSocksServer(t)
	defer stop()
	dialer, err := client.NewDialer("socks5://" + socksAddr)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := dialer.DialContext(ctx, "udp", echoAddr)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	require.Equal(t, echoAddr, conn.RemoteAddr().String())
	require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	_, err = conn.Write([]byte("dialed"))
	require.NoError(t, err)
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "dialed", string(buf[:n]))

	pc, err := dialer.ListenPacket(ctx)
	require.NoError(t, err)
	defer func() { _ = pc.Close() }()
	require.NoError(t, pc.SetDeadline(time.Now().Add(3*time.Second)))
	dst, err := cudp.ParseAddr(echoAddr)
	require.NoError(t, err)
	_, err = pc.WriteTo([]byte("packet"), dst)
	require.NoError(t, err)
	n, from, err := pc.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "packet", string(buf[:n]))
	require.Equal(t, echoAddr, from.String())
}

// RFC 1928 §6: the association ends with its TCP control connection, so a
// reader must not stay blocked on a relay that no longer exists.
func TestDialerUDPEndsWithControlConnection(t *testing.T) {
	srv := server.New()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	served := make(chan struct{})
	go func() { defer close(served); _ = srv.Serve(ln) }()

	dialer, err := client.NewDialer("socks5://" + ln.Addr().String())
	require.NoError(t, err)
	pc, err := dialer.ListenPacket(context.Background())
	require.NoError(t, err)
	defer func() { _ = pc.Close() }()

	readErr := make(chan error, 1)
	go func() {
		_, _, err := pc.ReadFrom(make([]byte, 64))
		readErr <- err
	}()
	require.NoError(t, srv.Close())
	<-served
	select {
	case err := <-readErr:
		require.ErrorIs(t, err, net.ErrClosed)
	case <-time.After(3 * time.Second):
		t.Fatal("ReadFrom stayed blocked after the proxy dropped the control connection")
	}
}
