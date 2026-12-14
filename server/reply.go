package server

import (
	"io"
	"net"
	"net/netip"

	"github.com/AeonDave/go-s5/internal/protocol"
)

// SendReply writes a SOCKS5 reply with the given response code to the client.
// For RepSuccess the bind address is encoded into BND.ADDR/BND.PORT. Error
// replies, and addresses that are not an IP endpoint (a custom dialer's
// transport, for instance), carry the all-zero IPv4 address.
func SendReply(w io.Writer, rep uint8, bindAddr net.Addr) error {
	rsp := protocol.Reply{
		Version:  protocol.VersionSocks5,
		Response: rep,
		BndAddr:  protocol.AddrSpec{AddrType: protocol.ATYPIPv4, IP: net.IPv4zero},
	}
	if bnd, ok := addrPortOf(bindAddr); ok && rep == protocol.RepSuccess {
		rsp.BndAddr.IP = bnd.Addr().AsSlice()
		rsp.BndAddr.Port = int(bnd.Port())
		if bnd.Addr().Is6() {
			rsp.BndAddr.AddrType = protocol.ATYPIPv6
		}
	}

	wire, err := rsp.MarshalBinary()
	if err != nil {
		return err
	}
	return protocol.WriteFrame(w, wire)
}

// addrPortOf extracts the IP endpoint of a, unmapping IPv4-in-IPv6. It
// reports false for nil and for addresses that are not an IP and port.
func addrPortOf(a net.Addr) (netip.AddrPort, bool) {
	var ap netip.AddrPort
	switch a := a.(type) {
	case nil:
	case *net.TCPAddr:
		if a != nil {
			ap = a.AddrPort()
		}
	case *net.UDPAddr:
		if a != nil {
			ap = a.AddrPort()
		}
	default:
		ap, _ = netip.ParseAddrPort(a.String())
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), ap.Addr().IsValid()
}
