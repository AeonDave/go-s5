package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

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

// DialChain dials the first hop and builds a multi-hop chain over a single stream,
// issuing CONNECT+Handshake for each subsequent hop, then CONNECT to the final target.
// The chain must contain at least one Hop (the first SOCKS server).
// dialTimeout controls the TCP dial to the first hop; per-request timeouts are controlled
// by the client's options (WithHandshakeTimeout/WithIOTimeout).
func (c *Client) DialChain(ctx context.Context, chain []Hop, finalTarget string, dialTimeout time.Duration) (net.Conn, error) {
	if len(chain) == 0 {
		return nil, errors.New("dialchain: empty chain")
	}

	conn, err := c.dialFirstHop(ctx, chain[0], dialTimeout)
	if err != nil {
		return nil, err
	}

	closeOnErr := func(e error) (net.Conn, error) {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, e
	}

	if len(chain) > 1 {
		nextConn, err := c.extendChain(ctx, conn, chain[1:])
		if err != nil {
			conn = nextConn
			return closeOnErr(err)
		}
		conn = nextConn
	}

	if finalTarget == "" {
		return conn, nil
	}

	if err := c.connectFinalTarget(ctx, conn, finalTarget); err != nil {
		return closeOnErr(err)
	}
	return conn, nil
}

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
	if err != nil {
		return nil, err
	}

	cleanup := func(e error) (net.Conn, error) {
		_ = conn.Close()
		return nil, e
	}

	if hop.TLSConfig != nil {
		tconn, err := c.tlsHandshake(ctx, conn, hop.TLSConfig)
		if err != nil {
			return cleanup(err)
		}
		conn = tconn
	}

	if _, err := c.Handshake(ctx, conn, hop.Creds); err != nil {
		return cleanup(err)
	}

	return conn, nil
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

func (c *Client) extendChain(ctx context.Context, conn net.Conn, hops []Hop) (net.Conn, error) {
	current := conn
	for _, hop := range hops {
		dst, err := protocol.ParseAddrSpec(hop.Address)
		if err != nil {
			return current, err
		}
		if _, err = c.Connect(ctx, current, dst); err != nil {
			return current, err
		}
		if hop.TLSConfig != nil {
			tconn, err := c.tlsHandshake(ctx, current, hop.TLSConfig)
			if err != nil {
				return current, err
			}
			current = tconn
		}
		if _, err = c.Handshake(ctx, current, hop.Creds); err != nil {
			return current, err
		}
	}
	return current, nil
}

func (c *Client) connectFinalTarget(ctx context.Context, conn net.Conn, finalTarget string) error {
	dst, err := protocol.ParseAddrSpec(finalTarget)
	if err != nil {
		return err
	}
	_, err = c.Connect(ctx, conn, dst)
	return err
}
