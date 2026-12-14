package protocol

import (
	"fmt"
	"net"
	"strconv"
)

type AddrSpec struct {
	FQDN     string
	IP       net.IP
	Port     int
	AddrType byte
}

func (sf AddrSpec) String() string {
	if len(sf.IP) > 0 {
		return net.JoinHostPort(sf.IP.String(), strconv.Itoa(sf.Port))
	}
	return net.JoinHostPort(sf.FQDN, strconv.Itoa(sf.Port))
}

func (sf AddrSpec) Address() string {
	if sf.FQDN != "" {
		return fmt.Sprintf("%s (%s):%d", sf.FQDN, sf.IP, sf.Port)
	}
	return fmt.Sprintf("%s:%d", sf.IP, sf.Port)
}

func ParseAddrSpec(addr string) (AddrSpec, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return AddrSpec{}, err
	}

	portNum, err := strconv.Atoi(port)
	if err != nil {
		return AddrSpec{}, err
	}
	if portNum < 0 || portNum > 65535 {
		return AddrSpec{}, fmt.Errorf("port number out of range: %d", portNum)
	}

	ip := net.ParseIP(host)
	switch {
	case ip.To4() != nil:
		return AddrSpec{IP: ip, Port: portNum, AddrType: ATYPIPv4}, nil
	case ip.To16() != nil:
		return AddrSpec{IP: ip, Port: portNum, AddrType: ATYPIPv6}, nil
	default:
		return AddrSpec{FQDN: host, Port: portNum, AddrType: ATYPDomain}, nil
	}
}

func (sf AddrSpec) wireSize() (int, error) {
	if sf.Port < 0 || sf.Port > 65535 {
		return 0, fmt.Errorf("port number out of range: %d", sf.Port)
	}

	switch sf.AddrType {
	case ATYPIPv4:
		if sf.IP.To4() == nil {
			return 0, fmt.Errorf("invalid IPv4 address")
		}
		return 1 + net.IPv4len + 2, nil
	case ATYPIPv6:
		if sf.IP.To16() == nil {
			return 0, fmt.Errorf("invalid IPv6 address")
		}
		return 1 + net.IPv6len + 2, nil
	case ATYPDomain:
		if len(sf.FQDN) > 255 {
			return 0, fmt.Errorf("destination host name too long: %d", len(sf.FQDN))
		}
		return 1 + 1 + len(sf.FQDN) + 2, nil
	default:
		return 0, ErrUnrecognizedAddrType
	}
}

func (sf AddrSpec) appendWire(dst []byte) []byte {
	dst = append(dst, sf.AddrType)
	switch sf.AddrType {
	case ATYPIPv4:
		dst = append(dst, sf.IP.To4()...)
	case ATYPIPv6:
		dst = append(dst, sf.IP.To16()...)
	case ATYPDomain:
		dst = append(dst, byte(len(sf.FQDN)))
		dst = append(dst, sf.FQDN...)
	}
	return append(dst, byte(sf.Port>>8), byte(sf.Port))
}

func AddrTypeFromIP(ip net.IP) byte {
	// Treat nil as unknown instead of assuming IPv4 so callers can react to the
	// absence of an address type.
	if ip == nil {
		return ATYPDomain
	}
	if ip.To4() != nil {
		return ATYPIPv4
	}
	return ATYPIPv6
}
