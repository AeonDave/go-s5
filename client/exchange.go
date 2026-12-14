package client

import (
	"context"
	"fmt"
	"net"

	wire "github.com/AeonDave/go-s5/internal/protocol"
	"github.com/AeonDave/go-s5/protocol"
)

// exchange handles one request/reply pair. A nil request reads only the
// second BIND reply.
func (c *Client) exchange(ctx context.Context, conn net.Conn, op string, req *protocol.Request) (rep protocol.Reply, err error) {
	finish, err := beginIO(ctx, conn, c.ioTimeout)
	if err != nil {
		return rep, err
	}
	defer finish(&err)
	if req != nil {
		frame, err := req.MarshalBinary()
		if err != nil {
			return rep, fmt.Errorf("encode %s: %w", op, err)
		}
		if err := wire.WriteFrame(conn, frame); err != nil {
			return rep, fmt.Errorf("write %s: %w", op, err)
		}
	}
	rep, err = protocol.ParseReply(conn)
	if err != nil {
		return rep, fmt.Errorf("read %s reply: %w", op, err)
	}
	if rep.Response != protocol.RepSuccess {
		return rep, mapRepError(op, rep.Response)
	}
	return rep, nil
}

func mapRepError(op string, code byte) error {
	var msg string
	switch code {
	case protocol.RepServerFailure:
		msg = "general server failure"
	case protocol.RepRuleFailure:
		msg = "rule failure"
	case protocol.RepNetworkUnreachable:
		msg = "network unreachable"
	case protocol.RepHostUnreachable:
		msg = "host unreachable"
	case protocol.RepConnectionRefused:
		msg = "connection refused"
	case protocol.RepTTLExpired:
		msg = "ttl expired / timeout"
	case protocol.RepCommandNotSupported:
		msg = "command not supported"
	case protocol.RepAddrTypeNotSupported:
		msg = "address type not supported"
	default:
		msg = fmt.Sprintf("unknown rep code %d", code)
	}
	return fmt.Errorf("%s failed: %s", op, msg)
}
