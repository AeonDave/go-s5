package main

import (
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var errTestIO = errors.New("test I/O failure")

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errTestIO }

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errTestIO }

func TestSendResponseErrors(t *testing.T) {
	t.Run("write", func(t *testing.T) {
		client, peer := net.Pipe()
		defer client.Close()
		require.NoError(t, peer.Close())
		require.Error(t, sendResponse(client, io.Discard, "ping", 0))
	})
	t.Run("write timeout", func(t *testing.T) {
		client, peer := net.Pipe()
		defer client.Close()
		defer peer.Close()
		err := sendResponse(client, io.Discard, "ping", 50*time.Millisecond)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	})
	t.Run("read timeout", func(t *testing.T) {
		client, peer := net.Pipe()
		defer client.Close()
		defer peer.Close()
		go func() { _, _ = io.CopyN(io.Discard, peer, 4) }()
		err := sendResponse(client, io.Discard, "ping", 50*time.Millisecond)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	})
	t.Run("output", func(t *testing.T) {
		client, peer := net.Pipe()
		defer client.Close()
		defer peer.Close()
		go func() {
			_, _ = io.CopyN(io.Discard, peer, 4)
			_, _ = peer.Write([]byte("pong"))
		}()
		err := sendResponse(client, failingWriter{}, "ping", time.Second)
		require.ErrorIs(t, err, errTestIO)
	})
}

func TestPipeStdioErrors(t *testing.T) {
	t.Run("input", func(t *testing.T) {
		client, peer := net.Pipe()
		defer client.Close()
		defer peer.Close()
		require.ErrorIs(t, pipeStdio(client, failingReader{}, io.Discard), errTestIO)
	})
	t.Run("output", func(t *testing.T) {
		client, peer := net.Pipe()
		defer client.Close()
		defer peer.Close()
		go func() { _, _ = peer.Write([]byte("pong")) }()
		require.ErrorIs(t, pipeStdio(client, strings.NewReader(""), failingWriter{}), errTestIO)
	})
}

func TestRunDialStalledHandshake(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			defer conn.Close()
			<-done
		}
	}()
	err = runDial(dialOptions{socks: listener.Addr().String(), dest: "127.0.0.1:1", hs: "50ms"})
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
}
