// Package server implements a production-grade SOCKS5 server (RFC 1928) with
// CONNECT, BIND and UDP ASSOCIATE, pluggable authentication, rules,
// resolvers, middleware, metrics, admission control and graceful shutdown.
// On Linux the TCP relay uses splice(2) via io.Copy fast paths and the UDP
// relay moves batches of datagrams per syscall (recvmmsg/sendmmsg).
package server

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/AeonDave/go-s5/auth"
	"github.com/AeonDave/go-s5/handler"
	"github.com/AeonDave/go-s5/internal/buffer"
	"github.com/AeonDave/go-s5/internal/protocol"
	"github.com/AeonDave/go-s5/linkquality"
	"github.com/AeonDave/go-s5/resolver"
	"github.com/AeonDave/go-s5/rules"
)

// GPool is a goroutine pool abstraction (e.g. ants). When installed with
// WithGPool, each admitted connection is submitted once. Its relay work never
// queues behind that connection. Submit must return promptly and either run
// f exactly once asynchronously or return an error without queuing it.
// An error falls back to a goroutine.
type GPool interface {
	Submit(f func()) error
}

// ConnState describes a connection lifecycle phase reported to the
// WithConnState hook.
type ConnState int

// Connection lifecycle states, in order of occurrence.
const (
	// StateNew is reported right after the accept loop admits a connection.
	StateNew ConnState = iota
	// StateActive is reported when the SOCKS handshake begins.
	StateActive
	// StateClosed is reported after the connection finishes.
	StateClosed
)

// Server is a SOCKS5 server (RFC 1928) supporting CONNECT, BIND and UDP
// ASSOCIATE. Construct it with New and the With* options; the zero value is
// not usable. All exported methods are safe for concurrent use.
type Server struct {
	authMethods         []auth.Authenticator
	credentials         auth.CredentialStore
	resolver            resolver.NameResolver
	rules               rules.RuleSet
	rewriter            handler.AddressRewriter
	bindIP              net.IP
	logger              Logger
	dial                func(ctx context.Context, network, addr string) (net.Conn, error)
	dialWithRequest     func(ctx context.Context, network, addr string, request *handler.Request) (net.Conn, error)
	tcpBuffers          BufferPool
	udpBuffers          BufferPool
	gPool               GPool
	bindAcceptTimeout   time.Duration
	bindPeerCheckIPOnly bool
	handshakeTimeout    time.Duration
	tcpKeepAlivePeriod  time.Duration
	dialer              *net.Dialer
	udpMaxPeers         int
	udpIdleTimeout      time.Duration
	logConnections      bool
	baseContext         func(net.Listener) context.Context
	connContext         func(ctx context.Context, conn net.Conn) context.Context
	connStateHook       func(net.Conn, ConnState)
	connMetadata        func(net.Conn) map[string]string

	linkTracker    *linkquality.Tracker
	maxConnections int
	rateLimiter    *ipRateLimiter
	metrics        Metrics
	dialFQDN       bool
	tcpIdleTimeout time.Duration
	udpFullCone    bool
	advertiseIP    netip.Addr
	bindPorts      [2]uint16 // first and last, inclusive; zero first means any

	// Read-only once New returns, so the serving path needs no lock.
	handlers    map[byte]handler.Handler
	middlewares map[byte]handler.MiddlewareChain
	outbound    func(ctx context.Context, network, addr string, req *handler.Request) (net.Conn, error)

	mu          sync.Mutex
	listeners   map[*listenerState]struct{}
	activeConns int
	stopping    chan struct{}
	drained     chan struct{}
}

// ErrServerClosed is returned by Serve, ServeContext, ListenAndServe and
// ListenAndServeTLS after a call to Shutdown or Close.
var ErrServerClosed = errors.New("socks5: server closed")

// connReader is the per-connection reader handed to handlers as
// Request.Reader. It buffers the handshake, where the client sends several
// small messages, and reads the connection directly afterwards: a tunnel gains
// nothing from a second copy, and its buffer returns to the pool instead of
// idling for the life of the tunnel. A connReader is recycled when the request
// ends, so Request.Reader must not be retained past it (the contract of
// net/http request bodies).
type connReader struct {
	conn   net.Conn
	br     *bufio.Reader // nil once drained after the handshake
	direct bool          // the request is parsed: stop buffering
}

var (
	connReaderPool = sync.Pool{New: func() any { return new(connReader) }}
	bufioPool      = sync.Pool{New: func() any { return bufio.NewReader(nil) }}
)

func newConnReader(conn net.Conn) *connReader {
	cr := connReaderPool.Get().(*connReader)
	cr.conn, cr.br, cr.direct = conn, bufioPool.Get().(*bufio.Reader), false
	cr.br.Reset(conn)
	return cr
}

func putConnReader(cr *connReader) {
	cr.releaseBuffer()
	cr.conn = nil
	connReaderPool.Put(cr)
}

func (cr *connReader) releaseBuffer() {
	if cr.br != nil {
		cr.br.Reset(nil)
		bufioPool.Put(cr.br)
		cr.br = nil
	}
}

func (cr *connReader) Read(p []byte) (int, error) {
	if cr.br != nil {
		if !cr.direct || cr.br.Buffered() > 0 {
			return cr.br.Read(p)
		}
		cr.releaseBuffer()
	}
	return cr.conn.Read(p)
}

// replay forwards to dst the bytes the handshake read beyond the request and
// leaves the reader unbuffered.
func (cr *connReader) replay(dst io.Writer) (int64, error) {
	if cr.br == nil {
		return 0, nil
	}
	ahead, _ := cr.br.Peek(cr.br.Buffered())
	n := int64(len(ahead))
	var err error
	if n > 0 {
		err = protocol.WriteFrame(dst, ahead)
	}
	cr.releaseBuffer()
	if err != nil {
		return 0, err
	}
	return n, nil
}

// New builds a Server with the given options. Without WithCredential or
// WithAuthMethods the server accepts unauthenticated clients (NoAuth).
func New(opts ...Option) *Server {
	srv := &Server{
		listeners:  make(map[*listenerState]struct{}),
		stopping:   make(chan struct{}),
		tcpBuffers: buffer.NewPool(tcpBufferSize),
		udpBuffers: buffer.NewPool(udpBufferSize),
		resolver:   resolver.DNSResolver{},
		rules:      rules.NewPermitAll(),
		// Per-flow sockets must not pile up for the life of an association.
		udpIdleTimeout: 2 * time.Minute,
		logger:         NewLogger(log.New(io.Discard, "socks5: ", log.LstdFlags)),
	}
	srv.handlers = map[byte]handler.Handler{
		protocol.CommandConnect:   srv.handleConnect,
		protocol.CommandBind:      srv.handleBind,
		protocol.CommandAssociate: srv.handleAssociate,
	}
	srv.middlewares = make(map[byte]handler.MiddlewareChain)

	for _, opt := range opts {
		opt(srv)
	}

	if len(srv.authMethods) == 0 {
		if srv.credentials != nil {
			srv.authMethods = []auth.Authenticator{&auth.UserPassAuthenticator{Credentials: srv.credentials}}
		} else {
			srv.authMethods = []auth.Authenticator{&auth.NoAuthAuthenticator{}}
		}
	}

	for command, chain := range srv.middlewares {
		if last := srv.handlers[command]; last != nil {
			srv.handlers[command] = func(ctx context.Context, w io.Writer, req *handler.Request) error {
				return chain.Execute(ctx, w, req, last)
			}
		}
	}
	srv.outbound = srv.outboundDialer()
	return srv
}

// ListenAndServe listens on the network address and serves SOCKS5 until the
// server is shut down. It returns ErrServerClosed after Shutdown or Close.
func (sf *Server) ListenAndServe(network, addr string) error {
	l, err := net.Listen(network, addr)
	if err != nil {
		return err
	}
	return sf.ServeContext(context.Background(), l)
}

// ListenAndServeTLS is ListenAndServe over a TLS listener. With
// tls.RequireAndVerifyClientCert the client certificate details are exposed
// to rules and handlers via the auth context (tls.* payload keys).
func (sf *Server) ListenAndServeTLS(network, addr string, c *tls.Config) error {
	l, err := tls.Listen(network, addr, c)
	if err != nil {
		return err
	}
	return sf.ServeContext(context.Background(), l)
}

// Serve accepts and serves SOCKS5 connections on l until the server is shut
// down. It returns ErrServerClosed after Shutdown or Close.
func (sf *Server) Serve(l net.Listener) error {
	return sf.ServeContext(context.Background(), l)
}

func (sf *Server) rejectConn(conn net.Conn, reason RejectReason) {
	remote := conn.RemoteAddr()
	_ = conn.Close()
	if sf.metrics != nil {
		sf.metrics.ConnRejected(reason)
	}
	if sf.logConnections && sf.logger != nil {
		sf.logger.Infof("rejected %s (%s)", remote, reason)
	}
}

func (sf *Server) onAcceptedConn(ctx context.Context, conn net.Conn, state *listenerState, active int) {
	if sf.tcpKeepAlivePeriod > 0 {
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.SetKeepAlive(true)
			_ = tcp.SetKeepAlivePeriod(sf.tcpKeepAlivePeriod)
		}
	}
	connCtx := sf.decorateConnContext(ctx, conn)
	cancelableCtx, cancel := connectionContext(ctx, connCtx)
	var stopQueued func() bool
	if sf.gPool != nil {
		stopQueued = context.AfterFunc(cancelableCtx, func() { _ = conn.Close() })
	}
	sf.trackConnState(conn, StateNew)
	if sf.metrics != nil {
		sf.metrics.ConnAccepted()
	}
	if sf.logConnections && sf.logger != nil {
		sf.logger.Infof("accepted %s -> %s (active=%d)", conn.RemoteAddr(), conn.LocalAddr(), active)
	}
	sf.goFunc(func() {
		defer cancel()
		if stopQueued != nil {
			stopQueued()
		}
		sf.trackConnState(conn, StateActive)
		if err := sf.ServeConnContext(cancelableCtx, conn); err != nil {
			sf.logger.Errorf("server: %v", err)
		}
		sf.trackConnState(conn, StateClosed)
		if sf.metrics != nil {
			sf.metrics.ConnClosed()
		}
		active := sf.releaseConn(state)
		if sf.logConnections && sf.logger != nil {
			sf.logger.Infof("closed %s -> %s (active=%d)", conn.RemoteAddr(), conn.LocalAddr(), active)
		}
	})
}

// ServeConn serves a single, already-accepted connection. Admission control
// (WithMaxConnections, WithConnectionRateLimit) is not applied: it belongs to
// the accept loop, and direct callers manage their own.
func (sf *Server) ServeConn(conn net.Conn) error {
	return sf.ServeConnContext(context.Background(), conn)
}

// ServeConnContext is like ServeConn but binds the provided context to the connection lifecycle.
func (sf *Server) ServeConnContext(ctx context.Context, conn net.Conn) (err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	defer func() { _ = conn.Close() }()
	if ctx.Done() != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer func() {
			if !stop() && err != nil {
				err = ctx.Err()
			}
		}()
	}

	sf.applyHandshakeDeadline(conn)
	if err := sf.tlsHandshakeIfAny(conn); err != nil {
		return err
	}

	bufConn := newConnReader(conn)
	defer putConnReader(bufConn)
	mr, err := protocol.ParseMethodRequest(bufConn)
	if err != nil {
		return fmt.Errorf("read method request: %w", err)
	}

	userAddr := ""
	if conn.RemoteAddr() != nil {
		userAddr = conn.RemoteAddr().String()
	}
	authContext, err := sf.authenticate(conn, bufConn, userAddr, mr.Methods)
	if err != nil {
		return fmt.Errorf("failed to authenticate: %w", err)
	}

	sf.enrichAuthFromTLS(conn, authContext)

	request, err := handler.ParseRequest(bufConn)
	if err != nil {
		if errors.Is(err, protocol.ErrUnrecognizedAddrType) {
			_ = SendReply(conn, protocol.RepAddrTypeNotSupported, nil)
		}
		return fmt.Errorf("failed to read destination address: %w", err)
	}
	if request.DstAddr.AddrType == protocol.ATYPDomain && request.DstAddr.FQDN == "" {
		// A dialer reads an empty host as the proxy machine itself.
		_ = SendReply(conn, protocol.RepHostUnreachable, nil)
		return errors.New("empty destination domain name")
	}
	if sf.handlers[request.Command] == nil {
		_ = SendReply(conn, protocol.RepCommandNotSupported, nil)
		return fmt.Errorf("unrecognized command[%d]", request.Command)
	}

	sf.clearHandshakeDeadline(conn)
	bufConn.direct = true
	request.AuthContext = authContext
	request.LocalAddr = conn.LocalAddr()
	request.RemoteAddr = conn.RemoteAddr()
	request.Context = ctx
	request.Metadata = sf.buildMetadata(conn)
	return sf.handleRequest(ctx, conn, request)
}

func (sf *Server) applyHandshakeDeadline(conn net.Conn) {
	if sf.handshakeTimeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(sf.handshakeTimeout))
	}
}

func (sf *Server) clearHandshakeDeadline(conn net.Conn) {
	if sf.handshakeTimeout > 0 {
		_ = conn.SetDeadline(time.Time{})
	}
}

func (sf *Server) tlsHandshakeIfAny(conn net.Conn) error {
	if tconn, ok := conn.(*tls.Conn); ok {
		if err := tconn.Handshake(); err != nil {
			return err
		}
	}
	return nil
}

func (sf *Server) enrichAuthFromTLS(conn net.Conn, authContext *auth.AContext) {
	tconn, ok := conn.(*tls.Conn)
	if !ok || authContext == nil {
		return
	}
	state := tconn.ConnectionState()
	if !state.HandshakeComplete || len(state.PeerCertificates) == 0 {
		return
	}
	leaf := state.PeerCertificates[0]
	if authContext.Payload == nil {
		authContext.Payload = map[string]string{}
	}
	authContext.Payload["tls.subject"] = leaf.Subject.String()
	authContext.Payload["tls.issuer"] = leaf.Issuer.String()
	if len(leaf.DNSNames) > 0 {
		authContext.Payload["tls.san.dns"] = leaf.DNSNames[0]
	}
	if ips := allIPsFromCert(leaf); len(ips) > 0 {
		authContext.Payload["tls.san.ip"] = strings.Join(ips, ",")
	}
	sum := sha256.Sum256(leaf.Raw)
	authContext.Payload["tls.fingerprint.sha256"] = hex.EncodeToString(sum[:])
}

func allIPsFromCert(cert *x509.Certificate) []string {
	if cert == nil || len(cert.IPAddresses) == 0 {
		return nil
	}
	res := make([]string, 0, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		res = append(res, ip.String())
	}
	return res
}

func (sf *Server) authenticate(conn io.Writer, bufConn io.Reader, userAddr string, methods []byte) (*auth.AContext, error) {
	for _, authMethod := range sf.authMethods {
		if slices.Contains(methods, authMethod.GetCode()) {
			return authMethod.Authenticate(bufConn, conn, userAddr)
		}
	}
	_, _ = conn.Write([]byte{protocol.VersionSocks5, protocol.MethodNoAcceptable})
	return nil, protocol.ErrNoSupportedAuth
}

func (sf *Server) goFunc(f func()) {
	if sf.gPool == nil || sf.gPool.Submit(f) != nil {
		go f()
	}
}

func (sf *Server) decorateConnContext(ctx context.Context, conn net.Conn) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if sf.connContext != nil {
		if derived := sf.connContext(ctx, conn); derived != nil {
			ctx = derived
		}
	}
	return ctx
}

func (sf *Server) trackConnState(conn net.Conn, state ConnState) {
	if sf.connStateHook != nil {
		sf.connStateHook(conn, state)
	}
}

func (sf *Server) buildMetadata(conn net.Conn) map[string]string {
	if sf.connMetadata == nil {
		return nil
	}
	raw := sf.connMetadata(conn)
	if len(raw) == 0 {
		return nil
	}
	return maps.Clone(raw)
}

// LinkQualityTracker returns the tracker used for outbound hops, if enabled.
func (sf *Server) LinkQualityTracker() *linkquality.Tracker {
	return sf.linkTracker
}
