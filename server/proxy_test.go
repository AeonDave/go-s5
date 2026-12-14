package server

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/AeonDave/go-s5/handler"
	"github.com/stretchr/testify/require"
)

func TestDuplexWithoutHalfCloseTerminates(t *testing.T) {
	peer, backend := net.Pipe()
	defer backend.Close()
	defer peer.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	// net.Pipe does not implement CloseWrite. EOF must still release the
	// backend instead of waiting indefinitely for a reply that needs EOF.
	err := New().proxyDuplex(ctx, peer, io.Discard, &handler.Request{Reader: strings.NewReader("")})
	require.NoError(t, err)
	require.NoError(t, ctx.Err())
}

type failedUpstream struct {
	net.Conn
	err error
}

func (c failedUpstream) Read([]byte) (int, error) { return 0, c.err }

func TestDuplexPreservesFirstFailure(t *testing.T) {
	client, downstream := net.Pipe()
	defer downstream.Close()
	defer client.Close()
	peer, backend := net.Pipe()
	defer backend.Close()
	defer peer.Close()
	want := errors.New("upstream read failed")
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	err := New().proxyDuplex(ctx, failedUpstream{peer, want}, client, &handler.Request{Reader: client})
	require.ErrorIs(t, err, want)
}

// The handshake buffer must hand over every byte it read ahead and then go
// back to the pool: an idle tunnel has no use for it.
func TestConnReaderStopsBufferingAfterHandshake(t *testing.T) {
	newReader := func() *connReader {
		c := &scriptedConn{}
		c.input.Reset([]byte("hsAHEAD"))
		cr := newConnReader(c)
		handshake := make([]byte, 2)
		_, err := io.ReadFull(cr, handshake)
		require.NoError(t, err)
		require.Equal(t, "hs", string(handshake))
		cr.direct = true
		return cr
	}

	cr := newReader()
	rest, err := io.ReadAll(cr)
	require.NoError(t, err)
	require.Equal(t, "AHEAD", string(rest))
	require.Nil(t, cr.br, "buffer still held after it was drained")
	putConnReader(cr)

	cr = newReader()
	var relayed strings.Builder
	n, err := cr.replay(&relayed)
	require.NoError(t, err)
	require.EqualValues(t, 5, n)
	require.Equal(t, "AHEAD", relayed.String())
	require.Nil(t, cr.br, "buffer still held after replay")
	putConnReader(cr)
}
