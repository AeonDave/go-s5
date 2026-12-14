// Package client implements a SOCKS5 client: method negotiation with NoAuth
// and username/password, CONNECT, BIND and UDP ASSOCIATE, plus multi-hop
// chaining over a single stream via DialChain. The client/tcp and client/udp
// subpackages provide stream and datagram helpers.
package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/AeonDave/go-s5/client/internal/logging"
	ctcp "github.com/AeonDave/go-s5/client/tcp"
	wire "github.com/AeonDave/go-s5/internal/protocol"
	"github.com/AeonDave/go-s5/protocol"
)

// Credentials represents username/password used during method sub-negotiation.
type Credentials struct {
	Username string
	Password string
}

// Option configures the Client.
type Option func(*Client)

// Client implements a minimal SOCKS5 client over an existing net.Conn stream.
// It supports method negotiation (NoAuth, User/Pass), CONNECT, BIND, and
// UDP ASSOCIATE. All operations work over the provided net.Conn and honor
// context deadlines combined with client timeouts.
type Client struct {
	handshakeTimeout time.Duration
	ioTimeout        time.Duration
	methods          []byte
	udpLocalAddr     *net.UDPAddr
	dialer           ContextDialer
	logger           logging.Logger
	udpKeepAliveIntv time.Duration
	udpKeepAliveData []byte
	pipelineProbe    time.Duration
	pipelining       sync.Map // chainKey -> bool: pipelining completed, or only a plain handshake did
}

// New creates a new Client.
func New(opts ...Option) *Client {
	c := &Client{
		handshakeTimeout: 5 * time.Second,
		ioTimeout:        10 * time.Second,
		methods:          nil,
		logger:           logging.NewNop(),
		udpKeepAliveData: []byte{0},
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// WithHandshakeTimeout sets a deadline for the initial SOCKS5 negotiation.
func WithHandshakeTimeout(d time.Duration) Option { return func(c *Client) { c.handshakeTimeout = d } }

// WithIOTimeout sets per-request read/write timeouts (CONNECT/BIND/ASSOCIATE).
func WithIOTimeout(d time.Duration) Option { return func(c *Client) { c.ioTimeout = d } }

// WithMethods overrides method preference for negotiation. If unset, the client
// prefers User/Pass when credentials are provided, otherwise NoAuth.
func WithMethods(methods []byte) Option {
	return func(c *Client) { c.methods = append([]byte(nil), methods...) }
}

// WithPipelining makes DialChain, and so Dialer, send each proxy its greeting,
// credentials and CONNECT in a single write instead of waiting for the reply
// to each: one round trip per proxy rather than two, or three with
// credentials.
//
// Proxies that read one message at a time and drop what arrived with it stay
// usable. Until a chain has completed a pipelined handshake, each reply gets
// at most probe (or the client's own timeout, if shorter). After silence or a
// malformed reply the chain is dialed again the plain way, and if that works
// the client stops pipelining to it. A refusal the proxy states (bad
// credentials, an unreachable target) is final and causes no second attempt.
// A chain that has completed a pipelined handshake gets the usual timeouts
// and no second attempt; if it then fails without a refusal, the next dial
// probes it again.
//
// probe must exceed the time proxies need to reach a target; one or two
// seconds suits most. If the first connection through a chain takes longer,
// it is abandoned and repeated, so the target may see a connection opened
// and dropped, and that chain is no longer pipelined.
//
// A pipelined greeting offers a single method: user/pass when the hop has
// credentials, none otherwise. The credentials therefore leave before the
// proxy has asked for them; a proxy that wants none turns the greeting down
// and is dialed again the plain way. The option has no effect together with
// WithMethods, on dials without a target (BIND, UDP), or when probe is not
// positive.
func WithPipelining(probe time.Duration) Option {
	return func(c *Client) { c.pipelineProbe = probe }
}

// WithUDPLocalAddr binds the UDP ASSOCIATE socket to a specific local address
// instead of letting the system choose one.
func WithUDPLocalAddr(addr *net.UDPAddr) Option { return func(c *Client) { c.udpLocalAddr = addr } }

// WithLogger installs a custom logger for helper packages. Passing nil silences
// all helper output.
func WithLogger(l Logger) Option {
	return func(c *Client) {
		if l == nil {
			c.logger = logging.NewNop()
			return
		}
		c.logger = l
	}
}

// WithUDPKeepAlive configures automatic keep-alive datagrams for UDP
// associations. When interval is non-positive the keep alive loop is disabled.
// payload may be nil, in which case a single zero byte is used.
func WithUDPKeepAlive(interval time.Duration, payload []byte) Option {
	return func(c *Client) {
		c.udpKeepAliveIntv = interval
		if len(payload) == 0 {
			c.udpKeepAliveData = []byte{0}
			return
		}
		c.udpKeepAliveData = append([]byte(nil), payload...)
	}
}

// ContextDialer is a minimal interface implemented by *net.Dialer and custom dialers.
type ContextDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// WithDialer sets a custom dialer used for the first TCP connection to the initial hop in DialChain.
// If not set, a net.Dialer with the provided dialTimeout will be used.
func WithDialer(d ContextDialer) Option { return func(c *Client) { c.dialer = d } }

// Handshake performs the SOCKS5 method negotiation on the given connection.
// It attempts User/Pass if creds is provided, otherwise NoAuth.
func (c *Client) Handshake(ctx context.Context, conn net.Conn, creds *Credentials) (mr protocol.MethodReply, err error) {
	methods := c.methods
	if len(methods) == 0 {
		if creds != nil {
			methods = []byte{protocol.MethodUserPassAuth, protocol.MethodNoAuth}
		} else {
			methods = []byte{protocol.MethodNoAuth}
		}
	}

	if len(methods) > 255 {
		return mr, errors.New("too many SOCKS authentication methods")
	}
	finish, err := beginIO(ctx, conn, c.handshakeTimeout)
	if err != nil {
		return mr, err
	}
	defer finish(&err)

	// Send method request
	req := protocol.NewMethodRequest(protocol.VersionSocks5, methods)
	if err := wire.WriteFrame(conn, req.Bytes()); err != nil {
		return mr, fmt.Errorf("write method request: %w", err)
	}

	// Read method reply
	mr, err = protocol.ParseMethodReply(conn)
	if err != nil {
		return mr, fmt.Errorf("read method reply: %w", err)
	}

	if !slices.Contains(methods, mr.Method) {
		return mr, protocol.ErrNotSupportMethod
	}
	switch mr.Method {
	case protocol.MethodNoAuth:
		return mr, nil
	case protocol.MethodUserPassAuth:
		if creds == nil {
			return mr, fmt.Errorf("server requires username/password but no credentials provided")
		}
		upr, reqErr := protocol.NewUserPassRequest(protocol.UserPassAuthVersion, []byte(creds.Username), []byte(creds.Password))
		if reqErr != nil {
			return mr, fmt.Errorf("build user/pass request: %w", reqErr)
		}
		if err := wire.WriteFrame(conn, upr.Bytes()); err != nil {
			return mr, fmt.Errorf("write user/pass request: %w", err)
		}
		ur, err := protocol.ParseUserPassReply(conn)
		if err != nil {
			return mr, fmt.Errorf("read user/pass reply: %w", err)
		}
		if ur.Status != protocol.AuthSuccess {
			return mr, protocol.ErrUserAuthFailed
		}
		return mr, nil
	default:
		return mr, protocol.ErrNotSupportMethod
	}
}

// Connect sends a CONNECT request for the given destination. On success the
// caller can start piping data over conn.
func (c *Client) Connect(ctx context.Context, conn net.Conn, dst protocol.AddrSpec) (protocol.Reply, error) {
	return c.exchange(ctx, conn, "CONNECT", &protocol.Request{
		Version: protocol.VersionSocks5, Command: protocol.CommandConnect, DstAddr: dst,
	})
}

// Request sends any SOCKS5 command, such as a server-specific extension, and
// returns its reply.
func (c *Client) Request(ctx context.Context, conn net.Conn, command byte, dst protocol.AddrSpec) (protocol.Reply, error) {
	return c.exchange(ctx, conn, fmt.Sprintf("command %#02x", command), &protocol.Request{
		Version: protocol.VersionSocks5, Command: command, DstAddr: dst,
	})
}

// ConnectStream sends a CONNECT request and, on success, wraps the provided
// connection into a tcp.Stream helper to simplify stream operations.
func (c *Client) ConnectStream(ctx context.Context, conn net.Conn, dst protocol.AddrSpec) (*ctcp.Stream, protocol.Reply, error) {
	rep, err := c.Connect(ctx, conn, dst)
	if err != nil {
		return nil, rep, err
	}
	stream, serr := ctcp.NewStream(conn, ctcp.WithLogger(c.logger))
	if serr != nil {
		return nil, rep, serr
	}
	return stream, rep, nil
}

// BindStart sends a BIND request with the expected peer address and returns the
// first reply, which contains the bind listener address. Use BindWait to wait
// for the second reply (peer connected) before exchanging data over conn.
func (c *Client) BindStart(ctx context.Context, conn net.Conn, expect protocol.AddrSpec) (protocol.Reply, error) {
	return c.exchange(ctx, conn, "BIND", &protocol.Request{
		Version: protocol.VersionSocks5, Command: protocol.CommandBind, DstAddr: expect,
	})
}

// BindWait waits for the second BIND reply indicating the peer has connected.
func (c *Client) BindWait(ctx context.Context, conn net.Conn) (protocol.Reply, error) {
	return c.exchange(ctx, conn, "BIND", nil)
}

// Bind is a convenience helper that performs both BIND steps.
func (c *Client) Bind(ctx context.Context, conn net.Conn, expect protocol.AddrSpec) (first protocol.Reply, second protocol.Reply, err error) {
	first, err = c.BindStart(ctx, conn, expect)
	if err != nil {
		return
	}
	second, err = c.BindWait(ctx, conn)
	return
}
