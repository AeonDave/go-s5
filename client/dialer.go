package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"

	cudp "github.com/AeonDave/go-s5/client/udp"
)

// Dialer dials through a chain of SOCKS5 proxies with the DialContext shape
// of net.Dialer, so it plugs into http.Transport, gRPC, database drivers and
// anything else that accepts a dial function. Host names are resolved by the
// last proxy, never locally.
type Dialer struct {
	// Client negotiates every hop. Nil uses New().
	Client *Client
	// Chain lists the proxies in dialing order. At least one is required.
	Chain []Hop
}

// NewDialer builds a Dialer from proxy URLs in dialing order, each of the
// form socks5://[user[:password]@]host[:port]. The port defaults to 1080 and
// socks5h is accepted as a synonym. Set Hop.TLSConfig on the returned chain
// to reach a proxy over TLS.
func NewDialer(proxies ...string) (*Dialer, error) {
	d := &Dialer{}
	for _, raw := range proxies {
		hop, err := ParseHop(raw)
		if err != nil {
			return nil, err
		}
		d.Chain = append(d.Chain, hop)
	}
	if len(d.Chain) == 0 {
		return nil, errors.New("socks5 dialer: no proxy")
	}
	return d, nil
}

// ParseHop parses a proxy URL of the form accepted by NewDialer.
func ParseHop(rawURL string) (Hop, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return Hop{}, fmt.Errorf("socks5 proxy URL: %w", err)
	}
	if u.Scheme != "socks5" && u.Scheme != "socks5h" {
		return Hop{}, fmt.Errorf("socks5 proxy URL: unsupported scheme %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return Hop{}, errors.New("socks5 proxy URL: missing host")
	}
	port := u.Port()
	if port == "" {
		port = "1080"
	}
	hop := Hop{Address: net.JoinHostPort(u.Hostname(), port)}
	if u.User != nil {
		password, _ := u.User.Password()
		hop.Creds = &Credentials{Username: u.User.Username(), Password: password}
	}
	return hop, nil
}

// DialContext connects to address through the chain. TCP networks return a
// CONNECT tunnel. UDP networks return a datagram connection to address over a
// UDP association: see ListenPacket for its lifetime and its one-proxy limit.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
		if address == "" {
			return nil, errors.New("socks5 dialer: missing address")
		}
		return d.client().DialChain(ctx, d.Chain, address, 0)
	case "udp", "udp4", "udp6":
		remote, err := cudp.ParseAddr(address)
		if err != nil {
			return nil, err
		}
		pc, err := d.ListenPacket(ctx)
		if err != nil {
			return nil, err
		}
		return &datagramConn{PacketConn: pc, remote: remote}, nil
	default:
		return nil, net.UnknownNetworkError(network)
	}
}

// Dial is DialContext with a background context.
func (d *Dialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

// ListenPacket opens a UDP association on the proxy. Address destinations
// with *net.UDPAddr, or with udp.Addr to have the proxy resolve a host name.
// Closing the PacketConn ends the association, and so does the loss of its
// control connection (RFC 1928 §6).
//
// UDP needs a chain of exactly one proxy. SOCKS5 carries datagrams outside
// the TCP chain, straight from this host to the relay, and a proxy reached
// through another one would see them come from a stranger.
func (d *Dialer) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	if len(d.Chain) != 1 {
		return nil, fmt.Errorf("socks5 dialer: UDP needs exactly one proxy, chain has %d", len(d.Chain))
	}
	c := d.client()
	control, err := c.DialChain(ctx, d.Chain, "", 0)
	if err != nil {
		return nil, err
	}
	assoc, _, err := c.UDPAssociate(ctx, control)
	if err != nil {
		_ = control.Close()
		return nil, err
	}
	pc := &associationConn{PacketConn: assoc.PacketConn(), control: control}
	go pc.watchControl()
	return pc, nil
}

func (d *Dialer) client() *Client {
	if d.Client != nil {
		return d.Client
	}
	return New()
}

// associationConn ties a UDP association to its TCP control connection.
type associationConn struct {
	net.PacketConn
	control net.Conn
}

// watchControl unblocks pending datagram I/O once the proxy drops the
// control connection, which ends the association on its side.
func (c *associationConn) watchControl() {
	var b [1]byte
	for {
		if _, err := c.control.Read(b[:]); err != nil {
			break
		}
	}
	_ = c.Close()
}

func (c *associationConn) Close() error {
	err := c.PacketConn.Close()
	_ = c.control.Close()
	return err
}

// datagramConn fixes the destination of a PacketConn to present it as the
// net.Conn of a dialed UDP network.
type datagramConn struct {
	net.PacketConn
	remote cudp.Addr
}

// Read returns the next datagram sent by the remote endpoint. Like a
// connected UDP socket it discards those of other senders, which a full-cone
// proxy relays too.
func (c *datagramConn) Read(b []byte) (int, error) {
	for {
		n, from, err := c.ReadFrom(b)
		if err != nil || c.sentBy(from) {
			return n, err
		}
	}
}

// sentBy reports whether from is the remote endpoint. A remote dialed by name
// comes back as the address the proxy resolved it to, so only the port can be
// compared.
func (c *datagramConn) sentBy(from net.Addr) bool {
	sender, ok := from.(cudp.Addr)
	if !ok || sender.AddrSpec.Port != c.remote.AddrSpec.Port {
		return false
	}
	return c.remote.AddrSpec.IP == nil || c.remote.AddrSpec.IP.Equal(sender.AddrSpec.IP)
}

func (c *datagramConn) Write(b []byte) (int, error) { return c.WriteTo(b, c.remote) }

func (c *datagramConn) RemoteAddr() net.Addr { return c.remote }
