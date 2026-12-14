package server

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"

	"github.com/AeonDave/go-s5/handler"
)

// scriptedConn isolates SOCKS negotiation and dispatch from kernel and DNS costs.
type scriptedConn struct {
	net.Conn
	input bytes.Reader
	addr  net.TCPAddr
}

func (c *scriptedConn) Read(p []byte) (int, error)  { return c.input.Read(p) }
func (c *scriptedConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *scriptedConn) Close() error                { return nil }
func (c *scriptedConn) LocalAddr() net.Addr         { return &c.addr }
func (c *scriptedConn) RemoteAddr() net.Addr        { return &c.addr }

func BenchmarkServeConnHandshake(b *testing.B) {
	srv := New(WithConnectHandle(func(context.Context, io.Writer, *handler.Request) error { return nil }))
	c := &scriptedConn{addr: net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}}
	input := []byte{5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80}
	b.ReportAllocs()
	for b.Loop() {
		c.input.Reset(input)
		if err := srv.ServeConn(c); err != nil {
			b.Fatal(err)
		}
	}
}
