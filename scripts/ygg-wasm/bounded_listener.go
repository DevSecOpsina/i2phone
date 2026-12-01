//go:build js && wasm

// This file is added to a disposable pinned gonnect-netstack checkout by
// ygg-build.py. It replaces gonet.ListenTCP's fixed backlog of 4096 with an
// explicit small backlog; all endpoints live in the userspace VTun stack.
package vtun

import (
	"errors"
	"net/netip"

	"github.com/asciimoth/gonnect-netstack/helpers"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func (vt *VTun) ListenTCPBounded(addr netip.AddrPort, backlog int) (*gonet.TCPListener, error) {
	if err := vt.checkUp(); err != nil {
		return nil, err
	}
	if !addr.IsValid() || !addr.Addr().Is6() || addr.Addr().IsUnspecified() || addr.Port() == 0 || backlog < 1 || backlog > 16 {
		return nil, errors.New("invalid bounded VTun listener")
	}
	fa, network := helpers.ConvertToFullAddr(addr)
	var wq waiter.Queue
	ep, err := vt.stack.NewEndpoint(tcp.ProtocolNumber, network, &wq)
	if err != nil {
		return nil, errors.New(err.String())
	}
	if err := ep.Bind(fa); err != nil {
		ep.Close()
		return nil, errors.New(err.String())
	}
	if err := ep.Listen(backlog); err != nil {
		ep.Close()
		return nil, errors.New(err.String())
	}
	return gonet.NewTCPListener(vt.stack, &wq, ep), nil
}
