package socks5_test

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestProxyDuplex_WaitsForBothDirections(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer backend.Close()
	client := connectThrough(t, startServer(t), backend.Addr().String())
	defer client.Close()
	peer, err := backend.Accept()
	require.NoError(t, err)
	defer peer.Close()
	deadline := time.Now().Add(2 * time.Second)
	require.NoError(t, client.SetDeadline(deadline))
	require.NoError(t, peer.SetDeadline(deadline))

	_, err = io.WriteString(client, "left")
	require.NoError(t, err)
	require.NoError(t, client.(*net.TCPConn).CloseWrite())
	got, err := io.ReadAll(peer)
	require.NoError(t, err)
	require.Equal(t, "left", string(got))

	// Only send the response once the request EOF has crossed the tunnel.
	_, err = io.WriteString(peer, "right")
	require.NoError(t, err)
	require.NoError(t, peer.(*net.TCPConn).CloseWrite())
	got, err = io.ReadAll(client)
	require.NoError(t, err)
	require.Equal(t, "right", string(got))
}
