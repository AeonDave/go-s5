package socks5_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/AeonDave/go-s5/client"
	"github.com/AeonDave/go-s5/protocol"
	"github.com/AeonDave/go-s5/server"
	"github.com/stretchr/testify/require"
)

func TestUDPAssociateLargeDatagram(t *testing.T) {
	echo := newLocalUDP(t)
	go func() {
		buf := make([]byte, 65535)
		n, src, err := echo.ReadFromUDP(buf)
		if err == nil {
			_, _ = echo.WriteToUDP(buf[:n], src)
		}
	}()
	ctrl, err := net.Dial("tcp", startServer(t))
	require.NoError(t, err)
	defer ctrl.Close()
	handshakeNoAuth(t, ctrl)
	assoc, _, err := client.New().UDPAssociate(t.Context(), ctrl)
	require.NoError(t, err)
	defer assoc.Close()
	require.NoError(t, assoc.SetDeadline(time.Now().Add(2*time.Second)))
	payload := bytes.Repeat([]byte{0xab}, 48<<10)
	_, err = assoc.WriteToAddr(echo.LocalAddr().String(), payload)
	require.NoError(t, err)
	buf := make([]byte, len(payload))
	n, _, _, err := assoc.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, len(payload), n)
	require.True(t, bytes.Equal(payload, buf))
}

func TestUDPControlCloseInterruptsBlockedPeer(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	defer local.Close()
	dialed := make(chan struct{})
	srv := server.New(server.WithDial(func(context.Context, string, string) (net.Conn, error) {
		close(dialed)
		return local, nil
	}))
	addr, _ := serveLocal(t, t.Context(), srv)
	ctrl, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer ctrl.Close()
	handshakeNoAuth(t, ctrl)
	assoc, _, err := client.New().UDPAssociate(t.Context(), ctrl)
	require.NoError(t, err)
	defer assoc.Close()
	dst := protocol.AddrSpec{IP: net.IPv4(127, 0, 0, 1), Port: 53, AddrType: protocol.ATYPIPv4}
	_, err = assoc.WriteTo(dst, []byte("blocked write"))
	require.NoError(t, err)
	select {
	case <-dialed:
	case <-time.After(time.Second):
		t.Fatal("datagram not dispatched")
	}
	require.NoError(t, ctrl.Close())
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	require.NoError(t, srv.Shutdown(ctx))
	// The peer must already be closed, not merely scheduled for cleanup.
	require.ErrorIs(t, local.SetDeadline(time.Now()), io.ErrClosedPipe)
}
