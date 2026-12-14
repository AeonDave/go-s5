package server

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// A listener remains reachable by Close after a graceful stop until its last
// connection exits. All counts and transitions are protected by Server.mu.
type listenerState struct {
	close  func() error
	cancel context.CancelFunc
	active int
	exited bool
}

// connectionContext retains hook-provided values and deadlines without letting
// an independent context detach an operation from its owner.
func connectionContext(owner, base context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(base)
	if owner.Done() == nil || owner.Done() == base.Done() {
		return ctx, cancel
	}
	stop := context.AfterFunc(owner, cancel)
	return ctx, func() { stop(); cancel() }
}

// ServeContext serves SOCKS5 on l, closing l on return. Canceling ctx tears
// down this listener's connections; Shutdown lets in-flight requests finish.
func (sf *Server) ServeContext(ctx context.Context, l net.Listener) error {
	if ctx == nil {
		ctx = context.Background()
	}
	base := ctx
	if sf.baseContext != nil {
		if b := sf.baseContext(l); b != nil {
			base = b
		}
	}
	connCtx, cancel := connectionContext(ctx, base)
	state := &listenerState{close: sync.OnceValue(l.Close), cancel: cancel}
	defer func() { _ = state.close() }()
	sf.mu.Lock()
	if sf.drained != nil {
		sf.mu.Unlock()
		cancel()
		return ErrServerClosed
	}
	sf.listeners[state] = struct{}{}
	sf.mu.Unlock()
	defer sf.releaseListener(state)
	stopClose := context.AfterFunc(connCtx, func() { _ = state.close() })
	defer stopClose()

	var delay time.Duration
	for {
		if ctx.Err() != nil {
			cancel()
			return ctx.Err()
		}
		if base.Err() != nil {
			return base.Err()
		}
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				cancel()
				return ctx.Err()
			}
			if base.Err() != nil {
				return base.Err()
			}
			select {
			case <-sf.stopping:
				return ErrServerClosed
			default:
			}
			if !retryAccept(err) {
				cancel()
				return err
			}
			delay = min(max(5*time.Millisecond, 2*delay), time.Second)
			select {
			case <-sf.stopping:
				return ErrServerClosed
			case <-connCtx.Done():
			case <-time.After(delay):
			}
			continue
		}
		delay = 0
		if connCtx.Err() != nil {
			_ = conn.Close()
			continue
		}
		active, reason := sf.reserveConn(state, conn)
		if active == 0 {
			if reason == "" {
				_ = conn.Close()
				return ErrServerClosed
			}
			sf.rejectConn(conn, reason)
			continue
		}
		sf.onAcceptedConn(connCtx, conn, state, active)
	}
}

func retryAccept(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout() || errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE)
}

func (sf *Server) releaseListener(state *listenerState) {
	sf.mu.Lock()
	state.exited = true
	idle := state.active == 0
	if idle {
		delete(sf.listeners, state)
	}
	sf.mu.Unlock()
	if idle {
		state.cancel()
	}
}

// Reserve before invoking hooks or submitting work: multiple accept loops
// share both the cap and the same shutdown boundary.
func (sf *Server) reserveConn(state *listenerState, conn net.Conn) (int, RejectReason) {
	var ip netip.Addr
	if sf.rateLimiter != nil {
		ip = remoteIP(conn)
	}
	sf.mu.Lock()
	defer sf.mu.Unlock()
	if sf.drained != nil {
		return 0, ""
	}
	if sf.maxConnections > 0 && sf.activeConns >= sf.maxConnections {
		return 0, RejectMaxConnections
	}
	if ip.IsValid() && !sf.rateLimiter.allow(ip, time.Now()) {
		return 0, RejectRateLimited
	}
	state.active++
	sf.activeConns++
	return sf.activeConns, ""
}

func (sf *Server) releaseConn(state *listenerState) int {
	sf.mu.Lock()
	state.active--
	idle := state.exited && state.active == 0
	if idle {
		delete(sf.listeners, state)
	}
	sf.activeConns--
	active := sf.activeConns
	if active == 0 && sf.drained != nil {
		close(sf.drained)
	}
	sf.mu.Unlock()
	if idle {
		state.cancel()
	}
	return active
}

func (sf *Server) stop(force bool) (<-chan struct{}, error) {
	sf.mu.Lock()
	if sf.drained == nil {
		close(sf.stopping)
		sf.drained = make(chan struct{})
		if sf.activeConns == 0 {
			close(sf.drained)
		}
	}
	listeners := make([]*listenerState, 0, len(sf.listeners))
	for state := range sf.listeners {
		listeners = append(listeners, state)
	}
	sf.mu.Unlock()

	var err error
	for _, state := range listeners {
		if force {
			state.cancel()
		}
		if e := state.close(); e != nil && err == nil {
			err = e
		}
	}
	return sf.drained, err
}

// Close stops accepting connections and cancels all outstanding work, even
// after a previous Shutdown timed out.
func (sf *Server) Close() error {
	_, err := sf.stop(true)
	return err
}

// Shutdown stops accepting connections and waits for active requests to drain.
// A timeout leaves them running; call Close to force them down.
func (sf *Server) Shutdown(ctx context.Context) error {
	drained, err := sf.stop(false)
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-drained:
		return err
	default:
	}
	select {
	case <-drained:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
