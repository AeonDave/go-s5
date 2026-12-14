package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"time"

	"github.com/AeonDave/go-s5/handler"
	"github.com/AeonDave/go-s5/internal/protocol"
)

func (sf *Server) handleBind(ctx context.Context, writer io.Writer, request *handler.Request) error {
	addr := sf.pickBindTCPAddr(request)
	var ln *net.TCPListener
	err := sf.listenInRange(func(port int) (err error) {
		addr.Port = port
		ln, err = net.ListenTCP("tcp", addr)
		return err
	})
	if err != nil {
		if err := SendReply(writer, protocol.RepServerFailure, nil); err != nil {
			return fmt.Errorf(fmtFailedSendReply, err)
		}
		return fmt.Errorf("listen tcp (bind) failed: %w", err)
	}

	if err := SendReply(writer, protocol.RepSuccess, sf.advertised(ln.Addr(), request)); err != nil {
		sf.closeIgnoreErr(nameBindListener, ln)
		return fmt.Errorf(fmtFailedSendReply, err)
	}

	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	peer, err := sf.acceptBindPeer(ln, writer, request)
	stop()
	sf.closeIgnoreErr(nameBindListener, ln)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	defer sf.closeIgnoreErr("bind peer", peer)
	if err := SendReply(writer, protocol.RepSuccess, peer.RemoteAddr()); err != nil {
		return fmt.Errorf(fmtFailedSendReply, err)
	}
	return sf.proxyDuplex(ctx, peer, writer, request)
}

// bindAttempts bounds the ports one request may try, and with it what a
// client can make the server spend on an exhausted WithBindPorts range.
const bindAttempts = 128

// listenInRange calls listen with ports of the WithBindPorts range until one
// is free, starting at a random port so that concurrent requests rarely
// collide. Without a range the system picks the port.
func (sf *Server) listenInRange(listen func(port int) error) error {
	first, last := int(sf.bindPorts[0]), int(sf.bindPorts[1])
	if first == 0 || last < first {
		return listen(0)
	}
	n := last - first + 1
	offset := rand.IntN(n)
	var err error
	for i := range min(n, bindAttempts) {
		if err = listen(first + (offset+i)%n); err == nil {
			return nil
		}
	}
	return err
}

// advertised returns the address to report to the client for a listening
// socket: the WithAdvertiseIP address if set, and never the wildcard address,
// which many clients use as given. A socket bound to it is reachable where
// the client reached the control connection.
func (sf *Server) advertised(local net.Addr, request *handler.Request) net.Addr {
	ap, ok := addrPortOf(local)
	if !ok {
		return local
	}
	ip := ap.Addr()
	if sf.advertiseIP.IsValid() {
		ip = sf.advertiseIP
	} else if control, ok := addrPortOf(request.LocalAddr); ok && ip.IsUnspecified() {
		ip = control.Addr()
	}
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, ap.Port()))
}

func (sf *Server) pickBindTCPAddr(request *handler.Request) *net.TCPAddr {
	if sf.bindIP != nil {
		return &net.TCPAddr{IP: sf.bindIP, Port: 0}
	}
	if tcpLocal, ok := request.LocalAddr.(*net.TCPAddr); ok && tcpLocal != nil {
		return &net.TCPAddr{IP: tcpLocal.IP, Port: 0}
	}
	return &net.TCPAddr{IP: net.IPv4zero, Port: 0}
}

func (sf *Server) acceptBindPeer(ln *net.TCPListener, writer io.Writer, request *handler.Request) (net.Conn, error) {
	// The timeout bounds the entire wait, including rejected peers.
	if sf.bindAcceptTimeout > 0 {
		if err := ln.SetDeadline(time.Now().Add(sf.bindAcceptTimeout)); err != nil {
			return nil, err
		}
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				_ = SendReply(writer, protocol.RepTTLExpired, ln.Addr())
			}
			return nil, fmt.Errorf("bind accept failed: %w", err)
		}
		if !sf.isExpectedBindPeer(c, request) {
			sf.closeIgnoreErr("bind unexpected peer", c)
			continue
		}
		return c, nil
	}
}

func (sf *Server) isExpectedBindPeer(c net.Conn, request *handler.Request) bool {
	ra, okRA := c.RemoteAddr().(*net.TCPAddr)
	if !okRA {
		return true
	}
	return addrMatch(request.DestAddr, ra.IP, ra.Port, sf.bindPeerCheckIPOnly)
}

func addrMatch(expect *protocol.AddrSpec, ip net.IP, port int, ipOnly bool) bool {
	if expect == nil {
		return true
	}
	ipOK := expect.IP == nil || expect.IP.IsUnspecified() || expect.IP.Equal(ip)
	if ipOnly {
		return ipOK
	}
	portOK := expect.Port == 0 || expect.Port == port
	return ipOK && portOK
}
