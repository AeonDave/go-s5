package protocol

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
)

type Request struct {
	Version  byte
	Command  byte
	Reserved byte
	DstAddr  AddrSpec
}

func ParseRequest(r io.Reader) (req Request, err error) {
	req.Version, req.Command, req.Reserved, err = readMessage(r, &req.DstAddr)
	return req, err
}

// Requests and replies have the same frame layout. Read only the frame:
// callers may already have pipelined application bytes on the stream.
func readMessage(r io.Reader, addr *AddrSpec) (version, code, reserved byte, err error) {
	var header [2]byte
	if _, err = io.ReadFull(r, header[:]); err != nil {
		return 0, 0, 0, fmt.Errorf("read SOCKS header: %w", err)
	}
	version, code = header[0], header[1]
	if version != VersionSocks5 {
		return version, code, 0, fmt.Errorf("%w: %d", ErrNotSupportVersion, version)
	}
	if _, err = io.ReadFull(r, header[:]); err != nil {
		return version, code, 0, fmt.Errorf("read RSV and address type: %w", err)
	}
	reserved, addr.AddrType = header[0], header[1]
	var size int
	switch addr.AddrType {
	case ATYPIPv4:
		size = net.IPv4len
	case ATYPIPv6:
		size = net.IPv6len
	case ATYPDomain:
		if _, err = io.ReadFull(r, header[:1]); err != nil {
			return version, code, reserved, fmt.Errorf("read domain length: %w", err)
		}
		size = int(header[0])
	default:
		return version, code, reserved, ErrUnrecognizedAddrType
	}

	data := make([]byte, size+2)
	if _, err = io.ReadFull(r, data); err != nil {
		return version, code, reserved, fmt.Errorf("read address: %w", err)
	}
	switch addr.AddrType {
	case ATYPIPv4:
		addr.IP = net.IPv4(data[0], data[1], data[2], data[3])
	case ATYPIPv6:
		addr.IP = data[:size:size]
	case ATYPDomain:
		addr.FQDN = string(data[:size])
	}
	addr.Port = int(binary.BigEndian.Uint16(data[size:]))
	return version, code, reserved, nil
}

// MarshalBinary returns the SOCKS5 wire encoding of the request, or an error
// when its destination cannot be represented by the address field.
func (h Request) MarshalBinary() ([]byte, error) {
	size, err := h.DstAddr.wireSize()
	if err != nil {
		return nil, fmt.Errorf("invalid request destination: %w", err)
	}
	b := make([]byte, 0, 3+size)
	b = append(b, h.Version, h.Command, h.Reserved)
	return h.DstAddr.appendWire(b), nil
}

// Bytes returns the SOCKS5 wire encoding of the request. It returns nil when
// the destination is not representable; use MarshalBinary to inspect the error.
func (h Request) Bytes() []byte {
	b, err := h.MarshalBinary()
	if err != nil {
		return nil
	}
	return b
}

type Reply struct {
	Version  byte
	Response byte
	Reserved byte
	BndAddr  AddrSpec
}

func ParseReply(r io.Reader) (rep Reply, err error) {
	rep.Version, rep.Response, rep.Reserved, err = readMessage(r, &rep.BndAddr)
	return rep, err
}

// MarshalBinary returns the SOCKS5 wire encoding of the reply, or an error
// when its bind address cannot be represented by the address field.
func (sf Reply) MarshalBinary() ([]byte, error) {
	size, err := sf.BndAddr.wireSize()
	if err != nil {
		return nil, fmt.Errorf("invalid reply address: %w", err)
	}
	b := make([]byte, 0, 3+size)
	b = append(b, sf.Version, sf.Response, sf.Reserved)
	return sf.BndAddr.appendWire(b), nil
}

// Bytes returns the SOCKS5 wire encoding of the reply. It returns nil when the
// bind address is not representable; use MarshalBinary to inspect the error.
func (sf Reply) Bytes() []byte {
	b, err := sf.MarshalBinary()
	if err != nil {
		return nil
	}
	return b
}
