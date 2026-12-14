package server

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/AeonDave/go-s5/auth"
	"github.com/AeonDave/go-s5/handler"
	"github.com/AeonDave/go-s5/internal/protocol"
	"github.com/AeonDave/go-s5/linkquality"
	"github.com/AeonDave/go-s5/resolver"
	"github.com/AeonDave/go-s5/rules"
)

// Option configures a Server at construction time; pass options to New.
type Option func(s *Server)

// BufferPool lends scratch buffers to concurrent TCP and UDP relays. Get must
// return an exclusively owned slice with positive capacity. Put returns it
// after the relay has finished; neither side may retain a borrowed buffer.
// UDP needs 64 KiB to hold any datagram: smaller buffers serve TCP only and
// the UDP relay allocates its own.
type BufferPool interface {
	Get() []byte
	Put([]byte)
}

// WithBufferPool replaces the default relay pools (32 KiB buffers for TCP,
// 64 KiB for UDP) with one shared pool. Nil keeps the defaults.
func WithBufferPool(pool BufferPool) Option {
	return func(s *Server) {
		if pool != nil {
			s.tcpBuffers, s.udpBuffers = pool, pool
		}
	}
}

// WithAuthMethods appends custom authenticators to the method negotiation list.
func WithAuthMethods(authMethods []auth.Authenticator) Option {
	return func(s *Server) { s.authMethods = append(s.authMethods, authMethods...) }
}

// WithCredential provides a credential store used by the default user/pass authenticator.
func WithCredential(cs auth.CredentialStore) Option {
	return func(s *Server) { s.credentials = cs }
}

// WithResolver overrides the DNS resolver used for FQDN targets.
func WithResolver(res resolver.NameResolver) Option {
	return func(s *Server) { s.resolver = res }
}

// WithRule sets the ACL evaluated before dialing the upstream target.
func WithRule(rule rules.RuleSet) Option {
	return func(s *Server) { s.rules = rule }
}

// WithRewriter installs an address rewriter that can mutate the destination before dialing.
func WithRewriter(rew handler.AddressRewriter) Option {
	return func(s *Server) { s.rewriter = rew }
}

// WithBindIP sets the bind address used for BIND/UDP sockets.
func WithBindIP(ip net.IP) Option {
	return func(s *Server) {
		if len(ip) > 0 {
			s.bindIP = append(make(net.IP, 0, len(ip)), ip...)
		}
	}
}

// WithLogger replaces the server logger. Nil keeps the current logger.
func WithLogger(l Logger) Option {
	return func(s *Server) {
		if l != nil {
			s.logger = l
		}
	}
}

// WithDial provides a custom dial function for CONNECT and UDP ASSOCIATE.
// TCP wrappers should forward CloseWrite to preserve half-close semantics.
// Without it the relay must close the connection on EOF.
func WithDial(dial func(ctx context.Context, network, addr string) (net.Conn, error)) Option {
	return func(s *Server) { s.dial = dial }
}

// WithDialAndRequest is like WithDial but also exposes the parsed request.
func WithDialAndRequest(dial func(ctx context.Context, network, addr string, req *handler.Request) (net.Conn, error)) Option {
	return func(s *Server) { s.dialWithRequest = dial }
}

// WithGPool submits one task per accepted connection, never nested relay tasks.
func WithGPool(pool GPool) Option {
	return func(s *Server) { s.gPool = pool }
}

// WithCommandHandle installs the handler for a SOCKS5 command byte: a
// replacement for CONNECT, BIND or UDP ASSOCIATE, or an extension command
// (Tor's RESOLVE 0xF0, for instance) that the server would otherwise refuse
// as unsupported. The handler sends the reply itself. An extension command
// receives its destination name unresolved, after rules have allowed it. A
// nil handler is ignored.
func WithCommandHandle(command byte, h handler.Handler) Option {
	return func(s *Server) {
		if h != nil {
			s.handlers[command] = h
		}
	}
}

// WithCommandMiddleware appends middleware executed before the handler of a
// SOCKS5 command byte. A nil middleware is ignored.
func WithCommandMiddleware(command byte, m handler.Middleware) Option {
	return func(s *Server) {
		if m != nil {
			s.middlewares[command] = append(s.middlewares[command], m)
		}
	}
}

// WithConnectHandle replaces the default CONNECT handler.
func WithConnectHandle(h handler.Handler) Option {
	return WithCommandHandle(protocol.CommandConnect, h)
}

// WithBindHandle replaces the default BIND handler.
func WithBindHandle(h handler.Handler) Option {
	return WithCommandHandle(protocol.CommandBind, h)
}

// WithAssociateHandle replaces the default UDP ASSOCIATE handler.
func WithAssociateHandle(h handler.Handler) Option {
	return WithCommandHandle(protocol.CommandAssociate, h)
}

// WithConnectMiddleware appends middleware executed before the CONNECT handler.
func WithConnectMiddleware(m handler.Middleware) Option {
	return WithCommandMiddleware(protocol.CommandConnect, m)
}

// WithBindMiddleware appends middleware executed before the BIND handler.
func WithBindMiddleware(m handler.Middleware) Option {
	return WithCommandMiddleware(protocol.CommandBind, m)
}

// WithAssociateMiddleware appends middleware executed before the UDP ASSOCIATE handler.
func WithAssociateMiddleware(m handler.Middleware) Option {
	return WithCommandMiddleware(protocol.CommandAssociate, m)
}

// WithTCPIdleTimeout closes a CONNECT or BIND tunnel once neither direction
// has moved data for d, or one write has not completed within d. Zero, the
// default, leaves idle tunnels open and dead peers to TCP keepalive.
// Enforcing the limit takes the relay off the splice(2) path on Linux.
func WithTCPIdleTimeout(d time.Duration) Option {
	return func(s *Server) { s.tcpIdleTimeout = d }
}

// WithBindAcceptTimeout sets how long the server waits for the peer during BIND.
func WithBindAcceptTimeout(d time.Duration) Option {
	return func(s *Server) { s.bindAcceptTimeout = d }
}

// WithBindPeerCheckIPOnly switches peer validation to IP-only (ignoring port).
func WithBindPeerCheckIPOnly(b bool) Option {
	return func(s *Server) { s.bindPeerCheckIPOnly = b }
}

// WithHandshakeTimeout sets a deadline for initial negotiation and request parsing.
// Zero disables the handshake deadline.
func WithHandshakeTimeout(d time.Duration) Option {
	return func(s *Server) { s.handshakeTimeout = d }
}

// WithTCPKeepAlive enables TCP keepalives on accepted connections with the given period.
// Zero disables keepalives.
func WithTCPKeepAlive(period time.Duration) Option {
	return func(s *Server) { s.tcpKeepAlivePeriod = period }
}

// WithDialer sets a custom net.Dialer for outbound connections when a custom
// dial is not provided. The default dialer gives up connecting after 30
// seconds.
func WithDialer(d net.Dialer) Option {
	return func(s *Server) { s.dialer = &d }
}

// WithUDPAssociateLimits caps the destinations one UDP association may hold
// open and sets how long an idle one keeps its socket. Without this option
// destinations are unlimited and released after two idle minutes. maxPeers
// <= 0 means unlimited; idleTimeout <= 0 disables idle cleanup.
func WithUDPAssociateLimits(maxPeers int, idleTimeout time.Duration) Option {
	return func(s *Server) {
		s.udpMaxPeers = maxPeers
		s.udpIdleTimeout = idleTimeout
	}
}

// WithUDPFullCone relays each UDP association through one outbound socket
// instead of one per destination. The client then keeps a single public
// endpoint for every destination and receives datagrams from any remote host
// that sends to it, as hole punching, STUN and peer-to-peer protocols require
// (RFC 4787 endpoint-independent mapping and filtering). Hosts the client
// never contacted can reach it too, so leave this off unless needed. In this
// mode both sockets of an association bind the WithBindIP address, or every
// address without it, datagrams bypass WithDial, WithDialAndRequest and
// WithDialer, and the peer cap of WithUDPAssociateLimits does not apply.
func WithUDPFullCone(enabled bool) Option {
	return func(s *Server) { s.udpFullCone = enabled }
}

// WithAdvertiseIP sets the address reported to clients in BIND and UDP
// ASSOCIATE replies, for a server behind NAT or a container port mapping
// whose own socket address clients cannot reach.
func WithAdvertiseIP(ip net.IP) Option {
	return func(s *Server) {
		addr, _ := netip.AddrFromSlice(ip)
		s.advertiseIP = addr.Unmap()
	}
}

// WithBindPorts restricts BIND listeners and UDP relay sockets to the
// inclusive port range first-last, so a firewall or port mapping can admit
// them. A request fails while every port of the range is taken. A zero first
// port or an empty range leaves the choice to the system.
func WithBindPorts(first, last uint16) Option {
	return func(s *Server) { s.bindPorts = [2]uint16{first, last} }
}

// WithBaseContext installs a base context factory that is invoked once per listener.
// ServeContext derives each connection context from the returned value.
func WithBaseContext(fn func(net.Listener) context.Context) Option {
	return func(s *Server) { s.baseContext = fn }
}

// WithConnContext decorates the per-connection context before handlers and dialers run.
// The provided ctx is derived from ServeContext; return nil to keep the original value.
func WithConnContext(fn func(ctx context.Context, conn net.Conn) context.Context) Option {
	return func(s *Server) { s.connContext = fn }
}

// WithConnState registers a hook that receives connection lifecycle transitions (StateNew, StateActive, StateClosed).
func WithConnState(fn func(net.Conn, ConnState)) Option {
	return func(s *Server) { s.connStateHook = fn }
}

// WithConnMetadata installs a callback used to attach static metadata to handler.Request.Metadata.
// The returned map is shallow-copied per connection.
func WithConnMetadata(fn func(net.Conn) map[string]string) Option {
	return func(s *Server) { s.connMetadata = fn }
}

// WithConnectionLogging enables or disables per-connection accept/close logs.
func WithConnectionLogging(enabled bool) Option {
	return func(s *Server) { s.logConnections = enabled }
}

// WithLinkQuality enables link quality tracking for outbound hops.
func WithLinkQuality(tr *linkquality.Tracker) Option {
	return func(s *Server) { s.linkTracker = tr }
}

// WithMaxConnections caps the number of concurrently served connections.
// When the cap is reached the accept loop closes new connections immediately,
// before any SOCKS traffic, with an O(1) check. n <= 0 means unlimited.
func WithMaxConnections(n int) Option {
	return func(s *Server) { s.maxConnections = n }
}

// WithConnectionRateLimit limits accepted connections per source IP using a
// token bucket: each source may open bursts of up to burst connections and
// sustain perSecond connections per second afterwards. Excess connections are
// closed before the handshake. perSecond <= 0 disables the limiter; burst < 1
// is raised to 1. Idle buckets are swept above an internal threshold. This
// does not impose a hard bound on the number of active source addresses.
func WithConnectionRateLimit(perSecond float64, burst int) Option {
	return func(s *Server) {
		if perSecond <= 0 {
			s.rateLimiter = nil
			return
		}
		s.rateLimiter = newIPRateLimiter(perSecond, burst)
	}
}

// WithMetrics installs a Metrics implementation that receives connection,
// request and relay events. Pass nil to disable (the default); when disabled
// the only cost on the serving path is a nil check.
func WithMetrics(m Metrics) Option {
	return func(s *Server) { s.metrics = m }
}

// WithDialFQDN controls how CONNECT requests carrying a domain name are
// dialed. When enabled the server skips its own resolution step and hands the
// hostname straight to the dialer, restoring the net.Dialer dual-stack
// "Happy Eyeballs" fallback (RFC 8305) and per-attempt address selection.
// The configured resolver is then bypassed for CONNECT, and rules, rewriters
// and middleware observe a request whose DestAddr still carries the FQDN with
// a nil IP. BIND and UDP ASSOCIATE are unaffected.
func WithDialFQDN(enabled bool) Option {
	return func(s *Server) { s.dialFQDN = enabled }
}
