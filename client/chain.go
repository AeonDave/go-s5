package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	wire "github.com/AeonDave/go-s5/internal/protocol"
	"github.com/AeonDave/go-s5/protocol"
)

// Hop describes a single SOCKS5 hop in a multi-hop chain.
// Address is the hop's SOCKS server address in "host:port" form.
// Creds and TLSConfig are optional per-hop settings.
type Hop struct {
	Address   string
	Creds     *Credentials
	TLSConfig *tls.Config
}

// handshakeMode selects how DialChain negotiates with each hop.
type handshakeMode int

const (
	// handshakePlain waits for the reply to each message before the next.
	handshakePlain handshakeMode = iota
	// handshakeProbing pipelines to a chain that has not yet proven it copes,
	// giving its replies no longer than the WithPipelining window.
	handshakeProbing
	// handshakePipelined pipelines to a proven chain with the usual timeouts.
	handshakePipelined
)

// DialChain dials the first hop and builds a multi-hop chain over a single stream,
// issuing CONNECT+Handshake for each subsequent hop, then CONNECT to the final target.
// The chain must contain at least one Hop (the first SOCKS server).
// dialTimeout controls the TCP dial to the first hop; per-request timeouts are controlled
// by the client's options (WithHandshakeTimeout/WithIOTimeout).
// See WithPipelining to spend one round trip per hop instead of two or three.
func (c *Client) DialChain(ctx context.Context, chain []Hop, finalTarget string, dialTimeout time.Duration) (net.Conn, error) {
	if len(chain) == 0 {
		return nil, errors.New("dialchain: empty chain")
	}
	key := chainKey(chain)
	works, known := c.pipelining.Load(key)
	// Pipelining needs a request to send early and a method known in advance.
	if c.pipelineProbe <= 0 || finalTarget == "" || len(c.methods) > 0 || works == false {
		conn, _, err := c.dialChain(ctx, chain, finalTarget, dialTimeout, handshakePlain)
		return conn, err
	}
	mode := handshakeProbing
	if known {
		mode = handshakePipelined
	}
	conn, refused, err := c.dialChain(ctx, chain, finalTarget, dialTimeout, mode)
	if err == nil {
		c.pipelining.Store(key, true)
		return conn, nil
	}
	if refused || ctx.Err() != nil {
		return nil, err
	}
	if known {
		// The proxy behind the address may no longer be the one that coped:
		// probe again, with the fallback, on the next dial.
		c.pipelining.CompareAndDelete(key, true)
		return nil, err
	}
	// Silence or a broken reply from proxies that have never completed a
	// pipelined handshake: they may take one message at a time and have
	// dropped the rest. Ask again the plain way and remember what works.
	if conn, _, err = c.dialChain(ctx, chain, finalTarget, dialTimeout, handshakePlain); err == nil {
		c.pipelining.LoadOrStore(key, false)
	}
	return conn, err
}

// chainKey identifies what was learned about pipelining: the proxies and, for
// each, whether credentials are offered, since that changes the greeting.
func chainKey(chain []Hop) string {
	var key strings.Builder
	for _, hop := range chain {
		key.WriteString(hop.Address)
		if hop.Creds != nil {
			key.WriteByte('+')
		}
		key.WriteByte(' ')
	}
	return key.String()
}

// dialChain connects to the first hop and negotiates with every hop in turn,
// asking each to reach the next one. refused reports a failure that
// negotiating the other way would meet too.
func (c *Client) dialChain(ctx context.Context, chain []Hop, target string, dialTimeout time.Duration, mode handshakeMode) (_ net.Conn, refused bool, err error) {
	conn, err := c.dialFirstHop(ctx, chain[0], dialTimeout)
	if err != nil {
		return nil, true, err
	}
	for i, hop := range chain {
		next := target
		if i+1 < len(chain) {
			next = chain[i+1].Address
		}
		if i > 0 && hop.TLSConfig != nil {
			secured, err := c.tlsHandshake(ctx, conn, hop.TLSConfig)
			if err != nil {
				_ = conn.Close()
				return nil, true, err
			}
			conn = secured
		}
		if mode == handshakePlain {
			err = c.negotiateHop(ctx, conn, hop, next)
		} else {
			refused, err = c.pipelineHop(ctx, conn, hop, next, mode == handshakeProbing)
		}
		if err != nil {
			_ = conn.Close()
			return nil, refused, err
		}
	}
	return conn, false, nil
}

// dialFirstHop opens the transport to the first proxy, with TLS if the hop
// asks for it.
func (c *Client) dialFirstHop(ctx context.Context, hop Hop, dialTimeout time.Duration) (net.Conn, error) {
	to := dialTimeout
	if to <= 0 {
		to = 5 * time.Second
	}

	dialCtx, cancel := context.WithTimeout(ctx, to)
	defer cancel()

	d := c.dialer
	if d == nil {
		d = &net.Dialer{}
	}
	conn, err := d.DialContext(dialCtx, "tcp", hop.Address)
	if err != nil || hop.TLSConfig == nil {
		return conn, err
	}
	secured, err := c.tlsHandshake(ctx, conn, hop.TLSConfig)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return secured, nil
}

// negotiateHop runs the handshake one message at a time, then asks hop to
// connect to next unless it is empty.
func (c *Client) negotiateHop(ctx context.Context, conn net.Conn, hop Hop, next string) error {
	if _, err := c.Handshake(ctx, conn, hop.Creds); err != nil || next == "" {
		return err
	}
	dst, err := protocol.ParseAddrSpec(next)
	if err != nil {
		return err
	}
	_, err = c.Connect(ctx, conn, dst)
	return err
}

// pipelineHop sends hop its greeting, the credentials and the CONNECT to next
// in one write. That is possible only when offering a single method, whose
// selection is then known before the proxy confirms it. Timeouts mirror the
// plain handshake: one for negotiation, one for the request.
func (c *Client) pipelineHop(ctx context.Context, conn net.Conn, hop Hop, next string, probing bool) (refused bool, err error) {
	dst, err := protocol.ParseAddrSpec(next)
	if err != nil {
		return true, err
	}
	connect, err := protocol.Request{Version: protocol.VersionSocks5, Command: protocol.CommandConnect, DstAddr: dst}.MarshalBinary()
	if err != nil {
		return true, fmt.Errorf("encode CONNECT: %w", err)
	}
	frame := []byte{protocol.VersionSocks5, 1, protocol.MethodNoAuth}
	if hop.Creds != nil {
		auth, err := protocol.NewUserPassRequest(protocol.UserPassAuthVersion, []byte(hop.Creds.Username), []byte(hop.Creds.Password))
		if err != nil {
			// A plain handshake still works if the proxy asks for none.
			return false, fmt.Errorf("build user/pass request: %w", err)
		}
		frame[2] = protocol.MethodUserPassAuth
		frame = append(frame, auth.Bytes()...)
	}
	frame = append(frame, connect...)

	negotiation, request := c.handshakeTimeout, c.ioTimeout
	if probing {
		negotiation, request = sooner(negotiation, c.pipelineProbe), sooner(request, c.pipelineProbe)
	}
	finish, err := beginIO(ctx, conn, negotiation)
	if err != nil {
		return false, err
	}
	refused, err = pipelinedHandshake(conn, frame, hop.Creds != nil)
	if finish(&err); err != nil {
		return refused, err
	}

	if finish, err = beginIO(ctx, conn, request); err != nil {
		return false, err
	}
	rep, err := protocol.ParseReply(conn)
	if finish(&err); err != nil {
		return false, fmt.Errorf("read CONNECT reply: %w", err)
	}
	if rep.Response != protocol.RepSuccess {
		return true, mapRepError("CONNECT", rep.Response)
	}
	return false, nil
}

// pipelinedHandshake writes frame and reads the replies to its greeting and
// credentials, leaving the reply to its request unread.
func pipelinedHandshake(conn net.Conn, frame []byte, withCreds bool) (refused bool, err error) {
	if err := wire.WriteFrame(conn, frame); err != nil {
		return false, fmt.Errorf("write pipelined handshake: %w", err)
	}
	selected, err := protocol.ParseMethodReply(conn)
	if err != nil {
		return false, fmt.Errorf("read method reply: %w", err)
	}
	if selected.Method != frame[2] {
		// With credentials a plain handshake also offers to go without them.
		return !withCreds, protocol.ErrNotSupportMethod
	}
	if !withCreds {
		return false, nil
	}
	status, err := protocol.ParseUserPassReply(conn)
	if err != nil {
		return false, fmt.Errorf("read user/pass reply: %w", err)
	}
	if status.Status != protocol.AuthSuccess {
		return true, protocol.ErrUserAuthFailed
	}
	return false, nil
}

// sooner returns limit, or timeout if that is set and shorter.
func sooner(timeout, limit time.Duration) time.Duration {
	if timeout > 0 && timeout < limit {
		return timeout
	}
	return limit
}

func (c *Client) tlsHandshake(ctx context.Context, conn net.Conn, config *tls.Config) (*tls.Conn, error) {
	if c.handshakeTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.handshakeTimeout)
		defer cancel()
	}

	tconn := tls.Client(conn, config)
	if err := tconn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}
	return tconn, nil
}
