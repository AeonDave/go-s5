package socks5_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/AeonDave/go-s5/client"
	"github.com/AeonDave/go-s5/protocol"
	"github.com/stretchr/testify/require"
)

func TestHandshakeRejectsUnofferedMethod(t *testing.T) {
	c, peer := net.Pipe()
	defer c.Close()
	defer peer.Close()
	go func() {
		_, _ = protocol.ParseMethodRequest(peer)
		_, _ = peer.Write([]byte{5, protocol.MethodNoAuth})
	}()
	cli := client.New(client.WithMethods([]byte{protocol.MethodUserPassAuth}))
	_, err := cli.Handshake(t.Context(), c, &client.Credentials{Username: "u", Password: "p"})
	require.ErrorIs(t, err, protocol.ErrNotSupportMethod)
}

func TestClientCanceledWhileReading(t *testing.T) {
	for _, op := range []string{"handshake", "connect", "bind", "bind-wait", "associate"} {
		t.Run(op, func(t *testing.T) {
			c, peer := net.Pipe()
			defer c.Close()
			defer peer.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			cli := client.New(client.WithHandshakeTimeout(0), client.WithIOTimeout(0))
			done := make(chan error, 1)
			go func() {
				dst := protocol.AddrSpec{IP: net.IPv4zero, AddrType: protocol.ATYPIPv4}
				var err error
				switch op {
				case "handshake":
					_, err = cli.Handshake(ctx, c, nil)
				case "connect":
					_, err = cli.Connect(ctx, c, dst)
				case "bind":
					_, err = cli.BindStart(ctx, c, dst)
				case "bind-wait":
					_, err = cli.BindWait(ctx, c)
				case "associate":
					_, _, err = cli.UDPAssociate(ctx, c)
				}
				done <- err
			}()
			require.NoError(t, peer.SetReadDeadline(time.Now().Add(time.Second)))
			switch op {
			case "handshake":
				_, err := protocol.ParseMethodRequest(peer)
				require.NoError(t, err)
			case "bind-wait":
				_, err := peer.Write([]byte{5}) // block on the rest of the reply
				require.NoError(t, err)
			default:
				_, err := protocol.ParseRequest(peer)
				require.NoError(t, err)
			}
			cancel()
			select {
			case err := <-done:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(time.Second):
				t.Fatal("context cancellation left the read blocked")
			}
		})
	}
}

func TestHandshakeUsesEarlierTimeout(t *testing.T) {
	c, peer := net.Pipe()
	defer c.Close()
	defer peer.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, err := client.New(client.WithHandshakeTimeout(30*time.Millisecond)).Handshake(ctx, c, nil)
	var ne net.Error
	require.True(t, errors.As(err, &ne) && ne.Timeout())
	deadline, _ := ctx.Deadline()
	require.Greater(t, time.Until(deadline), 500*time.Millisecond)
}
