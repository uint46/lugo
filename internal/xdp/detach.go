package xdp

import (
	"fmt"

	"github.com/cilium/ebpf/link"
)


func Detach(xdpLink link.Link) error {
	if xdpLink == nil {
		return fmt.Errorf("XDP link has nothing in it")
	}

	if err := xdpLink.Close(); err != nil {
		return fmt.Errorf("detach XDP program : %w",err)
	}

	return nil
}
