package server

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/AeonDave/go-s5/handler"
	"github.com/AeonDave/go-s5/internal/protocol"
	"github.com/AeonDave/go-s5/linkquality"
)

func (sf *Server) dialOut(ctx context.Context, network, addr string, req *handler.Request) (net.Conn, error) {
	start := time.Now()

	conn, err := sf.outbound(ctx, network, addr, req)

	if sf.linkTracker != nil {
		sf.linkTracker.RecordProbe(time.Since(start), err)
		if err == nil {
			conn = linkquality.WrapConn(conn, sf.linkTracker)
		}
	}
	return conn, err
}

// defaultDialTimeout bounds a connect to a destination that never answers,
// which the system would otherwise retry for up to two minutes.
const defaultDialTimeout = 30 * time.Second

// outboundDialer picks the configured dial path once, in New.
func (sf *Server) outboundDialer() func(context.Context, string, string, *handler.Request) (net.Conn, error) {
	if sf.dialWithRequest != nil {
		return sf.dialWithRequest
	}
	if sf.dial != nil {
		return func(ctx context.Context, network, addr string, _ *handler.Request) (net.Conn, error) {
			return sf.dial(ctx, network, addr)
		}
	}
	d := sf.dialer
	if d == nil {
		d = &net.Dialer{Timeout: defaultDialTimeout}
	}
	return func(ctx context.Context, network, addr string, _ *handler.Request) (net.Conn, error) {
		return d.DialContext(ctx, network, addr)
	}
}

func mapConnectDialError(err error) uint8 {
	if err == nil {
		return protocol.RepSuccess
	}

	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return protocol.RepTTLExpired
	}

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return protocol.RepTTLExpired
	}

	if errno := errnoFromError(err); errno != 0 {
		switch errno {
		case syscall.ECONNREFUSED:
			return protocol.RepConnectionRefused
		case syscall.ENETUNREACH, syscall.ENETDOWN, syscall.ENETRESET, syscall.EADDRNOTAVAIL:
			return protocol.RepNetworkUnreachable
		case syscall.EHOSTUNREACH, syscall.EHOSTDOWN:
			return protocol.RepHostUnreachable
		case syscall.ETIMEDOUT, syscall.EWOULDBLOCK:
			return protocol.RepTTLExpired
		}
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		switch {
		case dnsErr.IsNotFound:
			return protocol.RepHostUnreachable
		case dnsErr.Timeout():
			return protocol.RepTTLExpired
		}
	}

	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "refused"):
		return protocol.RepConnectionRefused
	case strings.Contains(msg, "network is unreachable") || strings.Contains(msg, "no route to host") || strings.Contains(msg, "unreachable"):
		return protocol.RepNetworkUnreachable
	case strings.Contains(msg, "i/o timeout") || strings.Contains(msg, "timed out"):
		return protocol.RepTTLExpired
	default:
		return protocol.RepHostUnreachable
	}
}

func errnoFromError(err error) syscall.Errno {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno
	}
	return 0
}
