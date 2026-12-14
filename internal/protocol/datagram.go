package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
)

const errDatagramTooShortMsg = "datagram too short"

type Datagram struct {
	RSV     uint16
	Frag    byte
	DstAddr AddrSpec
	Data    []byte
}

func NewDatagram(destAddr string, data []byte) (Datagram, error) {
	dstAddr, err := ParseAddrSpec(destAddr)
	if err != nil {
		return Datagram{}, err
	}
	if dstAddr.AddrType == ATYPDomain && len(dstAddr.FQDN) > math.MaxUint8 {
		return Datagram{}, errors.New("destination host name too long")
	}
	return Datagram{RSV: 0, Frag: 0, DstAddr: dstAddr, Data: data}, nil
}

const datagramHeaderLen = 4

func ParseDatagram(b []byte) (Datagram, error) {
	if len(b) < datagramHeaderLen {
		return Datagram{}, errors.New(errDatagramTooShortMsg)
	}

	da := Datagram{RSV: binary.BigEndian.Uint16(b[:2]), Frag: b[2], DstAddr: AddrSpec{AddrType: b[3]}}
	headLen := datagramHeaderLen

	switch da.DstAddr.AddrType {
	case ATYPIPv4:
		if len(b) < headLen+net.IPv4len+2 {
			return Datagram{}, errors.New(errDatagramTooShortMsg)
		}
		da.DstAddr.IP = net.IPv4(b[4], b[5], b[6], b[7])
		da.DstAddr.Port = int(binary.BigEndian.Uint16(b[8:10]))
		headLen += net.IPv4len + 2
	case ATYPIPv6:
		if len(b) < headLen+net.IPv6len+2 {
			return Datagram{}, errors.New(errDatagramTooShortMsg)
		}
		da.DstAddr.IP = append(net.IP(nil), b[4:4+net.IPv6len]...)
		da.DstAddr.Port = int(binary.BigEndian.Uint16(b[20:22]))
		headLen += net.IPv6len + 2
	case ATYPDomain:
		if len(b) < headLen+1 {
			return Datagram{}, errors.New(errDatagramTooShortMsg)
		}
		addrLen := int(b[4])
		if len(b) < headLen+1+addrLen+2 {
			return Datagram{}, errors.New(errDatagramTooShortMsg)
		}
		da.DstAddr.FQDN = string(b[5 : 5+addrLen])
		da.DstAddr.Port = int(binary.BigEndian.Uint16(b[5+addrLen : 7+addrLen]))
		headLen += 1 + addrLen + 2
	default:
		return Datagram{}, ErrUnrecognizedAddrType
	}

	da.Data = b[headLen:]
	return da, nil
}

func (sf *Datagram) Header() []byte {
	b, err := sf.appendHeader(nil)
	if err != nil {
		return nil
	}
	return b
}

// MarshalBinary returns the wire encoding of the datagram, or an error when
// its destination cannot be represented by the address field.
func (sf *Datagram) MarshalBinary() ([]byte, error) {
	size, err := sf.DstAddr.wireSize()
	if err != nil {
		return nil, fmt.Errorf("invalid datagram destination: %w", err)
	}
	b := make([]byte, 0, 3+size+len(sf.Data))
	b, err = sf.appendHeader(b)
	if err != nil {
		return nil, err
	}
	return append(b, sf.Data...), nil
}

func (sf *Datagram) Bytes() []byte {
	b, err := sf.MarshalBinary()
	if err != nil {
		return nil
	}
	return b
}

// WireSize returns the encoded length of the datagram (header + payload), or
// zero when the destination cannot be represented by the address field.
func (sf *Datagram) WireSize() int {
	size, err := sf.DstAddr.wireSize()
	if err != nil {
		return 0
	}
	return 3 + size + len(sf.Data)
}

// AppendBytes appends the wire encoding of the datagram (header + payload) to
// dst and returns the extended slice, letting callers reuse staging buffers
// instead of allocating per datagram. If the destination is invalid, dst is
// returned unchanged.
func (sf *Datagram) AppendBytes(dst []byte) []byte {
	var err error
	dst, err = sf.appendHeader(dst)
	if err != nil {
		return dst
	}
	return append(dst, sf.Data...)
}

func (sf *Datagram) appendHeader(dst []byte) ([]byte, error) {
	if _, err := sf.DstAddr.wireSize(); err != nil {
		return dst, fmt.Errorf("invalid datagram destination: %w", err)
	}
	dst = append(dst, byte(sf.RSV>>8), byte(sf.RSV), sf.Frag)
	return sf.DstAddr.appendWire(dst), nil
}
