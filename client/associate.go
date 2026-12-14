package client

import (
	"context"
	"errors"
	"fmt"
	"net"

	cudp "github.com/AeonDave/go-s5/client/udp"
	"github.com/AeonDave/go-s5/protocol"
)

// UDPAssociate opens a UDP association over the negotiated control connection
// conn. The association lives only as long as conn stays open (RFC 1928 §6).
// The local socket is configurable via WithUDPLocalAddr. Datagrams travel
// directly between this host and the proxy's relay: a proxy reached through
// other hops sees them arrive from an address its control connection did not
// come from, and one that validates the source drops them.
func (c *Client) UDPAssociate(ctx context.Context, conn net.Conn) (*cudp.Association, protocol.Reply, error) {
	if conn == nil {
		return nil, protocol.Reply{}, errors.New("nil connection")
	}
	var proxyHost string
	if peer := conn.RemoteAddr(); peer != nil {
		proxyHost, _, _ = net.SplitHostPort(peer.String())
	}
	// A client cannot know the source address the proxy will observe across
	// NAT, and RFC 1928 §6 then requires zeros. Advertising the local socket
	// would make address-checking servers drop every datagram.
	rep, err := c.exchange(ctx, conn, "ASSOCIATE", &protocol.Request{
		Version: protocol.VersionSocks5,
		Command: protocol.CommandAssociate,
		DstAddr: protocol.AddrSpec{IP: net.IPv4zero, AddrType: protocol.ATYPIPv4},
	})
	if err != nil {
		return nil, rep, err
	}

	// A relay address of zeros (a proxy bound to the wildcard address) or a
	// name stands for the proxy itself.
	relayHost := rep.BndAddr.FQDN
	if ip := rep.BndAddr.IP; len(ip) > 0 && !ip.IsUnspecified() {
		relayHost = ip.String()
	} else if relayHost == "" {
		relayHost = proxyHost
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", relayHost)
	if err != nil {
		return nil, rep, fmt.Errorf("resolve relay addr: %w", err)
	}
	relay := &net.UDPAddr{IP: ips[0], Port: rep.BndAddr.Port}

	network := "udp6"
	if relay.IP.To4() != nil {
		network = "udp4"
	}
	pc, err := net.ListenUDP(network, c.udpLocalAddr)
	if err != nil {
		return nil, rep, fmt.Errorf("listen udp: %w", err)
	}
	assoc, aerr := cudp.NewAssociation(pc, relay,
		cudp.WithLogger(c.logger),
		cudp.WithKeepAlive(c.udpKeepAliveIntv, c.udpKeepAliveData),
	)
	if aerr != nil {
		_ = pc.Close()
		return nil, rep, aerr
	}
	return assoc, rep, nil
}
