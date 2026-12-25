package xdp

import (
	"fmt"
	"net"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

func Attach(ifaceName string, collec *ebpf.Collection) (link.Link, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("find interface %q : %w", ifaceName, err)
	}

	prog := collec.Programs["xdp_load_balancer"]
	if prog == nil {
		return nil, fmt.Errorf("the XDP program with the name xdp_load_balancer is not found")
	}

	xdpLink, err := link.AttachXDP(link.XDPOptions{
		Program: prog,
		Interface: iface.Index,
		Flags: link.XDPGenericMode, // default
	})

	if err != nil {
		return nil, fmt.Errorf("attach XDP program to %s : %w" , ifaceName, err)
	}

	return xdpLink, nil

}
