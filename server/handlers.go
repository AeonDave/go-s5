package server

import (
	"context"
	"fmt"
	"io"
	"net"

	"github.com/AeonDave/go-s5/handler"
	"github.com/AeonDave/go-s5/internal/protocol"
)

func (sf *Server) handleRequest(parent context.Context, write io.Writer, req *handler.Request) error {
	if sf.metrics == nil {
		return sf.dispatchRequest(parent, write, req)
	}
	sf.metrics.Request(req.Command)
	err := sf.dispatchRequest(parent, write, req)
	sf.metrics.RequestDone(req.Command, err)
	return err
}

func (sf *Server) dispatchRequest(parent context.Context, write io.Writer, req *handler.Request) error {
	ctx := parent
	var release []context.CancelFunc
	defer func() {
		for _, cancel := range release {
			cancel()
		}
	}()
	setCtx := func(next context.Context) {
		if next == nil {
			return
		}
		if parent.Done() != nil && next.Done() != parent.Done() {
			var cancel context.CancelFunc
			next, cancel = connectionContext(parent, next)
			release = append(release, cancel)
		}
		ctx, req.Context = next, next
	}

	// Work on a copy to avoid mutating RawDestAddr
	destCopy := *req.RawDestAddr
	// BIND and ASSOCIATE need a concrete IP. CONNECT under WithDialFQDN keeps
	// the name for the dialer (preserving Happy Eyeballs), and an extension
	// command keeps it for its handler.
	skipResolve := sf.dialFQDN && req.Command == protocol.CommandConnect || req.Command > protocol.CommandAssociate
	if destCopy.FQDN == "" {
		// Nothing to resolve.
	} else if ip := net.ParseIP(destCopy.FQDN); ip != nil {
		// An IP literal sent as a name needs no lookup and must reach rules
		// as an IP, also when WithDialFQDN leaves names to the dialer.
		destCopy.IP = ip
	} else if !skipResolve {
		resolveCtx, ip, err := sf.resolver.Resolve(ctx, destCopy.FQDN)
		setCtx(resolveCtx)
		if err != nil {
			if err := SendReply(write, protocol.RepHostUnreachable, nil); err != nil {
				return fmt.Errorf(fmtFailedSendReply, err)
			}
			return fmt.Errorf("failed to resolve destination[%v]: %w", destCopy.FQDN, err)
		}
		destCopy.IP = ip
	}

	req.DestAddr = &destCopy
	if sf.rewriter != nil {
		rewriterCtx, rewritten := sf.rewriter.Rewrite(ctx, req)
		setCtx(rewriterCtx)
		if rewritten != nil {
			req.DestAddr = rewritten
		}
	}

	allowCtx, ok := sf.rules.Allow(ctx, req)
	setCtx(allowCtx)
	if !ok {
		if err := SendReply(write, protocol.RepRuleFailure, nil); err != nil {
			return fmt.Errorf(fmtFailedSendReply, err)
		}
		return fmt.Errorf("request to %v blocked by rules", req.RawDestAddr)
	}

	// ServeConnContext admits only commands that have a handler.
	return sf.handlers[req.Command](ctx, write, req)
}
