// Package tcp provides helpers to manage SOCKS5 CONNECT tunnels as enriched
// TCP streams. It wraps negotiated connections with ergonomic utilities for
// reads, writes, deadline handling, and bidirectional relays.
package tcp

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/AeonDave/go-s5/client/internal/logging"
	"github.com/AeonDave/go-s5/internal/protocol"
)

// Stream wraps a TCP connection negotiated through a SOCKS proxy and offers
// convenience helpers for common stream-oriented operations.
type Stream struct {
	conn                 net.Conn
	logger               logging.Logger
	relayBufPool         sync.Pool
	relayActivityTimeout time.Duration
}

// Option configures the Stream helper.
type Option func(*Stream)

const defaultRelayBufferSize = 32 * 1024

// NewStream validates and wraps conn into a Stream helper.
func NewStream(conn net.Conn, opts ...Option) (*Stream, error) {
	if conn == nil {
		return nil, errors.New("nil TCP connection")
	}
	s := &Stream{conn: conn, logger: logging.NewNop()}
	s.relayBufPool.New = func() any { return make([]byte, defaultRelayBufferSize) }
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if s.logger == nil {
		s.logger = logging.NewNop()
	}
	return s, nil
}

// WithLogger installs a logger for relay lifecycle events. Passing nil silences
// all logging.
func WithLogger(l logging.Logger) Option {
	return func(s *Stream) {
		if l == nil {
			s.logger = logging.NewNop()
			return
		}
		s.logger = l
	}
}

// WithRelayBufferSize overrides the copy buffer used by Relay. Size must be
// positive; otherwise the default is used.
func WithRelayBufferSize(size int) Option {
	if size <= 0 {
		size = defaultRelayBufferSize
	}
	return func(s *Stream) {
		s.relayBufPool.New = func() any { return make([]byte, size) }
	}
}

// WithRelayActivityTimeout ends Relay when a single read or write stalls for
// longer than d. The default, like any nonpositive duration, lets idle tunnels
// live and leaves existing deadlines in effect until the relay needs to
// interrupt pending I/O.
func WithRelayActivityTimeout(d time.Duration) Option {
	return func(s *Stream) { s.relayActivityTimeout = d }
}

// Conn returns the underlying TCP connection.
func (s *Stream) Conn() net.Conn {
	if s == nil {
		return nil
	}
	return s.conn
}

// Close closes the underlying TCP connection.
func (s *Stream) Close() error {
	if s == nil || s.conn == nil {
		return nil
	}
	return s.conn.Close()
}

// LocalAddr returns the local address for the underlying connection.
func (s *Stream) LocalAddr() net.Addr {
	if s == nil || s.conn == nil {
		return nil
	}
	return s.conn.LocalAddr()
}

// RemoteAddr returns the remote address for the underlying connection.
func (s *Stream) RemoteAddr() net.Addr {
	if s == nil || s.conn == nil {
		return nil
	}
	return s.conn.RemoteAddr()
}

// SetDeadline applies a deadline to the underlying connection.
func (s *Stream) SetDeadline(t time.Time) error {
	if s == nil || s.conn == nil {
		return errors.New("invalid TCP stream")
	}
	return s.conn.SetDeadline(t)
}

// SetReadDeadline applies a read deadline to the underlying connection.
func (s *Stream) SetReadDeadline(t time.Time) error {
	if s == nil || s.conn == nil {
		return errors.New("invalid TCP stream")
	}
	return s.conn.SetReadDeadline(t)
}

// SetWriteDeadline applies a write deadline to the underlying connection.
func (s *Stream) SetWriteDeadline(t time.Time) error {
	if s == nil || s.conn == nil {
		return errors.New("invalid TCP stream")
	}
	return s.conn.SetWriteDeadline(t)
}

// Write forwards payload to the remote peer.
func (s *Stream) Write(b []byte) (int, error) {
	if s == nil || s.conn == nil {
		return 0, errors.New("invalid TCP stream")
	}
	return s.conn.Write(b)
}

// WriteAll writes the full payload, retrying short writes until all bytes have
// been sent or an error occurs.
func (s *Stream) WriteAll(b []byte) error {
	if s == nil || s.conn == nil {
		return errors.New("invalid TCP stream")
	}
	return protocol.WriteFrame(s.conn, b)
}

// WriteString writes string payload to the connection.
func (s *Stream) WriteString(str string) (int, error) {
	if s == nil || s.conn == nil {
		return 0, errors.New("invalid TCP stream")
	}
	return io.WriteString(s.conn, str)
}

// Read reads up to len(b) bytes from the stream.
func (s *Stream) Read(b []byte) (int, error) {
	if s == nil || s.conn == nil {
		return 0, errors.New("invalid TCP stream")
	}
	return s.conn.Read(b)
}

// ReadFull reads exactly len(b) bytes into b. It returns io.ErrUnexpectedEOF
// if the stream closes before all bytes are read.
func (s *Stream) ReadFull(b []byte) error {
	if s == nil || s.conn == nil {
		return errors.New("invalid TCP stream")
	}
	_, err := io.ReadFull(s.conn, b)
	return err
}

// CopyTo copies the stream contents into dst until EOF or error.
func (s *Stream) CopyTo(dst io.Writer) (int64, error) {
	if s == nil || s.conn == nil {
		return 0, errors.New("invalid TCP stream")
	}
	if dst == nil {
		return 0, errors.New("nil destination writer")
	}
	return io.Copy(dst, s.conn)
}

// CopyFrom copies data from src into the stream until EOF or error.
func (s *Stream) CopyFrom(src io.Reader) (int64, error) {
	if s == nil || s.conn == nil {
		return 0, errors.New("invalid TCP stream")
	}
	if src == nil {
		return 0, errors.New("nil source reader")
	}
	return io.Copy(s.conn, src)
}

// Relay proxies traffic bidirectionally between the stream and peer. On EOF,
// it half-closes the destination's write side and lets the reverse direction
// finish; a destination that cannot half-close ends the relay instead. Cancellation or an I/O error ends the relay and forces both
// connections' deadlines to expire; a connection that rejects that deadline is
// closed to unblock pending I/O.
func (s *Stream) Relay(ctx context.Context, peer net.Conn) error {
	if s == nil || s.conn == nil {
		return errors.New("invalid TCP stream")
	}
	if peer == nil {
		return errors.New("nil peer connection")
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	s.logger.Debugf("tcp relay: start %s <-> %s", safeAddr(s.conn.LocalAddr()), safeAddr(peer.RemoteAddr()))

	var deadlines sync.Mutex
	results := make(chan relayResult, 2)
	copyLeg := func(dst, src net.Conn, direction relayDirection) {
		n, err := s.copyLoop(ctx, &deadlines, dst, src)
		results <- relayResult{direction: direction, bytes: n, err: err}
	}
	go copyLeg(peer, s.conn, directionOutbound)
	go copyLeg(s.conn, peer, directionInbound)

	var relayErr error
	interrupted := false
	done := ctx.Done()
	interrupt := func(cause error) {
		relayErr, interrupted = cause, true
		done = nil // Wait only for copy results once interrupted.
		cancel()
		s.logger.Debugf("tcp relay: interrupt (%v)", cause)

		// A refresh already in progress must finish before we expire the
		// deadlines. Future refreshes will see the canceled context.
		deadlines.Lock()
		defer deadlines.Unlock()
		now := time.Now()
		for _, conn := range []net.Conn{s.conn, peer} {
			if err := conn.SetDeadline(now); err != nil {
				_ = conn.Close()
			}
		}
	}

	for completed := 0; completed < 2; {
		select {
		case <-done:
			interrupt(ctx.Err())
		case res := <-results:
			completed++
			if interrupted {
				continue // Errors from interrupted I/O don't replace the cause.
			}
			if err := ctx.Err(); err != nil {
				interrupt(err)
				continue
			}
			// Without a half-close the other side never learns of this EOF
			// and the reverse direction would wait forever: end the relay.
			noHalfClose := errors.Is(res.err, errNoHalfClose)
			if noHalfClose {
				res.err = nil
			}
			s.logRelayResult(res)
			if res.err != nil || noHalfClose {
				interrupt(res.err)
			}
		}
	}
	return relayErr
}

// errNoHalfClose reports a clean EOF that dst has no CloseWrite to pass on.
var errNoHalfClose = errors.New("destination cannot half-close")

type relayDirection string

const (
	directionOutbound relayDirection = "stream->peer"
	directionInbound  relayDirection = "peer->stream"
)

type relayResult struct {
	direction relayDirection
	bytes     int64
	err       error
}

func (s *Stream) copyLoop(ctx context.Context, deadlines *sync.Mutex, dst, src net.Conn) (int64, error) {
	buf := s.borrowRelayBuffer()
	defer s.releaseRelayBuffer(buf)

	var total int64
	for {
		if err := s.refreshDeadline(ctx, deadlines, src.SetReadDeadline); err != nil {
			return total, err
		}
		n, err := src.Read(buf)
		if n > 0 {
			if err := s.refreshDeadline(ctx, deadlines, dst.SetWriteDeadline); err != nil {
				return total, err
			}
			wn, werr := dst.Write(buf[:n])
			total += int64(wn)
			if werr != nil {
				return total, werr
			}
			if wn != n {
				return total, io.ErrShortWrite
			}
		}
		if errors.Is(err, io.EOF) {
			if cw, ok := dst.(interface{ CloseWrite() error }); ok {
				return total, cw.CloseWrite()
			}
			return total, errNoHalfClose
		}
		if err != nil {
			return total, err
		}
	}
}

func (s *Stream) refreshDeadline(ctx context.Context, deadlines *sync.Mutex, set func(time.Time) error) error {
	if s.relayActivityTimeout <= 0 {
		return ctx.Err()
	}
	deadlines.Lock()
	defer deadlines.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	return set(time.Now().Add(s.relayActivityTimeout))
}

func (s *Stream) borrowRelayBuffer() []byte {
	if buf, ok := s.relayBufPool.Get().([]byte); ok && buf != nil {
		return buf
	}
	if s.relayBufPool.New != nil {
		if buf, ok := s.relayBufPool.New().([]byte); ok {
			return buf
		}
	}
	return make([]byte, defaultRelayBufferSize)
}

func (s *Stream) releaseRelayBuffer(buf []byte) {
	if buf == nil {
		return
	}
	s.relayBufPool.Put(buf)
}

func (s *Stream) logRelayResult(res relayResult) {
	if res.err == nil {
		s.logger.Debugf("tcp relay: %s closed after %d bytes (EOF)", res.direction, res.bytes)
	} else {
		s.logger.Errorf("tcp relay: %s failed after %d bytes: %v", res.direction, res.bytes, res.err)
	}
}

func safeAddr(addr net.Addr) string {
	if addr == nil {
		return "<nil>"
	}
	return addr.String()
}
