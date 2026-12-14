package server

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AeonDave/go-s5/handler"
)

type closeWriter interface {
	CloseWrite() error
}

type closeReader interface {
	CloseRead() error
}

func (sf *Server) closeIgnoreErr(name string, c any) {
	if c == nil {
		return
	}
	if cl, ok := c.(interface{ Close() error }); ok {
		if err := cl.Close(); err != nil {
			if !errors.Is(err, net.ErrClosed) && !strings.Contains(strings.ToLower(err.Error()), "use of closed network connection") {
				sf.logger.Errorf("close %s failed, %v", name, err)
			}
		}
	}
}

func isBenignNetClose(err error) bool {
	if err == nil {
		return true
	}
	msg := strings.ToLower(err.Error())
	return errors.Is(err, net.ErrClosed) || strings.Contains(msg, "use of closed network connection")
}

func isEOFOrClosed(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed)
}

// tcpWriter and tcpReader view a *net.TCPConn without its ReadFrom/WriteTo.
// Outside a kernel splice those methods degrade to io.Copy with a fresh
// 32 KiB buffer per direction, bypassing the pool.
type (
	tcpWriter net.TCPConn
	tcpReader net.TCPConn
)

func (w *tcpWriter) Write(p []byte) (int, error) { return (*net.TCPConn)(w).Write(p) }
func (r *tcpReader) Read(p []byte) (int, error)  { return (*net.TCPConn)(r).Read(p) }

// Proxy copies src to dst until EOF, then half-closes dst's write side where
// supported. If the copy fails it also closes src's read side. Stream sockets the kernel can splice are
// handed to it; every other pair shares a pooled buffer, still honoring a
// ReaderFrom or WriterTo implemented by a custom connection.
func (sf *Server) Proxy(dst io.Writer, src io.Reader) error {
	_, err := sf.proxyCount(dst, src, sf.newIdleClock())
	return err
}

// relayEpoch anchors idle clocks to the monotonic clock, so that a step of
// the wall clock cannot expire a live tunnel.
var relayEpoch = time.Now()

// newIdleClock returns the shared time of a tunnel's last activity in either
// direction, as an offset from relayEpoch, or nil without WithTCPIdleTimeout.
func (sf *Server) newIdleClock() *atomic.Int64 {
	if sf.tcpIdleTimeout <= 0 {
		return nil
	}
	clock := new(atomic.Int64)
	clock.Store(int64(time.Since(relayEpoch)))
	return clock
}

// proxyCount is Proxy returning the number of payload bytes moved, so callers
// can report relay volume without wrapping conns (which would defeat the
// splice/sendfile fast paths).
func (sf *Server) proxyCount(dst io.Writer, src io.Reader, idle *atomic.Int64) (int64, error) {
	n, err := sf.copyStream(dst, src, idle)
	if cw, ok := dst.(closeWriter); ok {
		if cErr := cw.CloseWrite(); cErr != nil && !isBenignNetClose(cErr) {
			sf.logger.Errorf("close write failed, %v", cErr)
		}
	}
	if err != nil {
		// After EOF there is nothing left to refuse, only a system call to
		// waste. A failed write is different: src may still be sending.
		if cr, ok := src.(closeReader); ok {
			_ = cr.CloseRead()
		}
	}
	return n, err
}

func (sf *Server) copyStream(dst io.Writer, src io.Reader, idle *atomic.Int64) (int64, error) {
	var ahead int64
	if cr, ok := src.(*connReader); ok {
		var err error
		if ahead, err = cr.replay(dst); err != nil {
			return 0, err
		}
		src = cr.conn
	}
	if idle == nil && canSplice(dst, src) {
		n, err := io.Copy(dst, src)
		return ahead + n, err
	}
	buf := sf.tcpBuffers.Get()
	defer sf.tcpBuffers.Put(buf)
	if idle != nil {
		n, err := copyUntilIdle(dst, src, buf[:cap(buf)], sf.tcpIdleTimeout, idle)
		return ahead + n, err
	}
	if c, ok := dst.(*net.TCPConn); ok {
		dst = (*tcpWriter)(c)
	}
	if c, ok := src.(*net.TCPConn); ok {
		src = (*tcpReader)(c)
	}
	n, err := io.CopyBuffer(dst, src, buf[:cap(buf)])
	return ahead + n, err
}

// copyUntilIdle copies like io.CopyBuffer but fails with a timeout once the
// tunnel has been idle for limit: no data moved in either direction, as
// recorded in the clock both directions share, or one write blocked that long.
func copyUntilIdle(dst io.Writer, src io.Reader, buf []byte, limit time.Duration, clock *atomic.Int64) (written int64, err error) {
	reads, _ := src.(interface{ SetReadDeadline(time.Time) error })
	writes, _ := dst.(interface{ SetWriteDeadline(time.Time) error })
	lastActive := func() time.Time { return relayEpoch.Add(time.Duration(clock.Load())) }
	for {
		if reads != nil {
			_ = reads.SetReadDeadline(lastActive().Add(limit))
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			now := time.Now()
			clock.Store(int64(now.Sub(relayEpoch)))
			if writes != nil {
				_ = writes.SetWriteDeadline(now.Add(limit))
			}
			wn, werr := dst.Write(buf[:n])
			written += int64(wn)
			if werr != nil {
				return written, werr
			}
			if wn != n {
				return written, io.ErrShortWrite
			}
		}
		switch {
		case rerr == nil:
		case errors.Is(rerr, io.EOF):
			return written, nil
		case errors.Is(rerr, os.ErrDeadlineExceeded) && time.Since(lastActive()) < limit:
			// The other direction is still moving data.
		default:
			return written, rerr
		}
	}
}

// duplex is the state of one bidirectional relay, kept in one allocation.
type duplex struct {
	sf     *Server
	peer   net.Conn  // the destination, or the peer accepted by BIND
	client io.Writer // the SOCKS client
	idle   *atomic.Int64
	fail   sync.Once
	err    error
	sent   int64
	legs   sync.WaitGroup
}

// abort interrupts blocked I/O in both directions.
func (d *duplex) abort() {
	_ = d.peer.Close()
	if c, ok := d.client.(io.Closer); ok {
		_ = c.Close()
	}
}

func (d *duplex) copyLeg(dst io.Writer, src io.Reader) int64 {
	n, err := d.sf.proxyCount(dst, src, d.idle)
	if err != nil && !errors.Is(err, io.EOF) {
		d.fail.Do(func() {
			d.err = err
			d.abort()
		})
	} else if _, ok := dst.(closeWriter); !ok {
		// A connection without half-close cannot signal EOF while
		// preserving the reverse stream. Don't strand the other copy.
		if _, ok := dst.(io.Closer); ok {
			d.fail.Do(d.abort)
		}
	}
	return n
}

// proxyDuplex relays between the client and peer until both directions end,
// preserving half-closes on EOF. Cancellation or an I/O failure interrupts
// blocked I/O; both legs are joined before the pooled reader is released.
func (sf *Server) proxyDuplex(ctx context.Context, peer net.Conn, client io.Writer, request *handler.Request) error {
	d := &duplex{sf: sf, peer: peer, client: client, idle: sf.newIdleClock()}
	stop := context.AfterFunc(ctx, d.abort)
	defer stop()

	// Run one leg on the connection worker. Submitting child work to the
	// same bounded pool would deadlock when all workers hold connections.
	d.legs.Go(func() { d.sent = d.copyLeg(peer, request.Reader) })
	received := d.copyLeg(client, peer)
	d.legs.Wait()
	if sf.metrics != nil {
		sf.metrics.RelayBytes(request, d.sent, received)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return d.err
}
