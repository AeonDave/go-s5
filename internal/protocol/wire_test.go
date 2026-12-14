package protocol

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
)

func TestParseDatagramPreservesReservedField(t *testing.T) {
	wire := []byte{0x12, 0x34, 0, ATYPIPv4, 127, 0, 0, 1, 0, 80}

	dg, err := ParseDatagram(wire)
	if err != nil {
		t.Fatalf("ParseDatagram() error = %v", err)
	}
	if dg.RSV != 0x1234 {
		t.Fatalf("ParseDatagram() RSV = %#04x, want %#04x", dg.RSV, 0x1234)
	}
	if got := dg.Bytes(); !bytes.Equal(got, wire) {
		t.Fatalf("Bytes() = %x, want %x", got, wire)
	}
}

func TestParseMethodVersions(t *testing.T) {
	tests := []struct {
		name  string
		parse func([]byte) error
		wire  []byte
	}{
		{
			name: "method request",
			parse: func(wire []byte) error {
				_, err := ParseMethodRequest(bytes.NewReader(wire))
				return err
			},
			wire: []byte{0x04, 1, MethodNoAuth},
		},
		{
			name: "method reply",
			parse: func(wire []byte) error {
				_, err := ParseMethodReply(bytes.NewReader(wire))
				return err
			},
			wire: []byte{0x04, MethodNoAuth},
		},
		{
			name: "user/pass reply",
			parse: func(wire []byte) error {
				_, err := ParseUserPassReply(bytes.NewReader(wire))
				return err
			},
			wire: []byte{0x05, AuthSuccess},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.parse(tt.wire); err == nil {
				t.Fatal("parser accepted an unsupported version")
			}
		})
	}
}

func TestNewMethodRequestCapsUnrepresentableMethodCount(t *testing.T) {
	methods := bytes.Repeat([]byte{MethodNoAuth}, 256)
	request := NewMethodRequest(VersionSocks5, methods)
	wire := request.Bytes()

	if len(wire) != 2+255 || wire[1] != 255 {
		t.Fatalf("wire length/count = %d/%d, want %d/255", len(wire), wire[1], 2+255)
	}
	parsed, err := ParseMethodRequest(bytes.NewReader(wire))
	if err != nil {
		t.Fatalf("ParseMethodRequest() error = %v", err)
	}
	if len(parsed.Methods) != 255 {
		t.Fatalf("parsed method count = %d, want 255", len(parsed.Methods))
	}
}

type oneByteReader struct {
	io.Reader
}

func (r oneByteReader) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return r.Reader.Read(p)
}

func TestWireParsersHandleFragmentedReads(t *testing.T) {
	parsers := []struct {
		name string
		wire []byte
		read func(io.Reader) error
	}{
		{
			name: "request", wire: []byte{VersionSocks5, CommandConnect, 0, ATYPIPv4, 127, 0, 0, 1, 0, 80},
			read: func(r io.Reader) error { _, err := ParseRequest(r); return err },
		},
		{
			name: "reply", wire: []byte{VersionSocks5, RepSuccess, 0, ATYPIPv4, 127, 0, 0, 1, 0, 80},
			read: func(r io.Reader) error { _, err := ParseReply(r); return err },
		},
		{
			name: "method request", wire: []byte{VersionSocks5, 1, MethodNoAuth},
			read: func(r io.Reader) error { _, err := ParseMethodRequest(r); return err },
		},
		{
			name: "method reply", wire: []byte{VersionSocks5, MethodNoAuth},
			read: func(r io.Reader) error { _, err := ParseMethodReply(r); return err },
		},
		{
			name: "user/pass request", wire: []byte{UserPassAuthVersion, 1, 'u', 1, 'p'},
			read: func(r io.Reader) error { _, err := ParseUserPassRequest(r); return err },
		},
		{
			name: "user/pass reply", wire: []byte{UserPassAuthVersion, AuthSuccess},
			read: func(r io.Reader) error { _, err := ParseUserPassReply(r); return err },
		},
	}
	for _, parser := range parsers {
		t.Run(parser.name, func(t *testing.T) {
			if err := parser.read(oneByteReader{Reader: bytes.NewReader(parser.wire)}); err != nil {
				t.Fatalf("parser rejected fragmented input: %v", err)
			}
		})
	}
}

func TestBytesRejectUnrepresentableAddresses(t *testing.T) {
	longHost := strings.Repeat("h", 256)
	requests := []Request{
		{Version: VersionSocks5, Command: CommandConnect, DstAddr: AddrSpec{AddrType: ATYPIPv4, IP: net.IPv6loopback, Port: 80}},
		{Version: VersionSocks5, Command: CommandConnect, DstAddr: AddrSpec{AddrType: ATYPDomain, FQDN: longHost, Port: 80}},
		{Version: VersionSocks5, Command: CommandConnect, DstAddr: AddrSpec{AddrType: ATYPIPv4, IP: net.IPv4(127, 0, 0, 1), Port: 65536}},
	}
	for i, request := range requests {
		if got := request.Bytes(); got != nil {
			t.Errorf("Request.Bytes() case %d emitted malformed wire bytes: %x", i, got)
		}
		if _, err := request.MarshalBinary(); err == nil {
			t.Errorf("Request.MarshalBinary() case %d accepted an unrepresentable destination", i)
		}
	}

	replies := []Reply{
		{Version: VersionSocks5, Response: RepSuccess, BndAddr: AddrSpec{AddrType: ATYPIPv4, IP: net.IPv6loopback, Port: 80}},
		{Version: VersionSocks5, Response: RepSuccess, BndAddr: AddrSpec{AddrType: ATYPDomain, FQDN: longHost, Port: 80}},
	}
	for i, reply := range replies {
		if got := reply.Bytes(); got != nil {
			t.Errorf("Reply.Bytes() case %d emitted malformed wire bytes: %x", i, got)
		}
		if _, err := reply.MarshalBinary(); err == nil {
			t.Errorf("Reply.MarshalBinary() case %d accepted an unrepresentable address", i)
		}
	}

	dg := Datagram{DstAddr: AddrSpec{AddrType: ATYPIPv4, IP: net.IPv6loopback, Port: 80}, Data: []byte{1}}
	if got := dg.Bytes(); got != nil {
		t.Errorf("Datagram.Bytes() emitted malformed wire bytes: %x", got)
	}
	if _, err := dg.MarshalBinary(); err == nil {
		t.Error("Datagram.MarshalBinary() accepted an unrepresentable destination")
	}
	if got := dg.Header(); got != nil {
		t.Errorf("Datagram.Header() emitted malformed wire bytes: %x", got)
	}
	prefix := []byte{9}
	if got := dg.AppendBytes(prefix); !bytes.Equal(got, prefix) {
		t.Errorf("AppendBytes() = %x, want unchanged invalid destination %x", got, prefix)
	}
	if got := dg.WireSize(); got != 0 {
		t.Errorf("WireSize() = %d, want 0 for invalid address", got)
	}
}

func TestControlFrameErrorsPreserveCause(t *testing.T) {
	for _, wire := range [][]byte{
		{5}, {5, 1, 0}, {5, 1, 0, ATYPIPv4, 127}, {5, 1, 0, ATYPDomain, 2, 'a'},
	} {
		_, reqErr := ParseRequest(bytes.NewReader(wire))
		_, repErr := ParseReply(bytes.NewReader(wire))
		if !errors.Is(reqErr, io.ErrUnexpectedEOF) || !errors.Is(repErr, io.ErrUnexpectedEOF) {
			t.Errorf("truncated %x: request=%v, reply=%v; want unexpected EOF", wire, reqErr, repErr)
		}
	}
}

func TestParseMethodRequestShortRead(t *testing.T) {
	for _, wire := range [][]byte{
		{VersionSocks5},
		{VersionSocks5, 2, MethodNoAuth},
	} {
		if _, err := ParseMethodRequest(bytes.NewReader(wire)); err == nil {
			t.Fatalf("ParseMethodRequest(%x) unexpectedly succeeded", wire)
		}
	}
}
