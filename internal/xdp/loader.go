package xdp

import (
	"encoding/binary"
	"fmt"
	"net"

	"github.com/cilium/ebpf"
)

const maxBackends = 64

type Backend struct {
	ID  uint32
	IP  net.IP
	MAC net.HardwareAddr
}

type Service struct {
	VIP      net.IP
	Port     uint16
	Protocol uint8
	LBMAC    net.HardwareAddr
}

type backendValue struct {
	IP  uint32
	ID  uint32
	MAC [6]byte
	Padding [2]byte; // padding to match the C struct size(16 bytes)
}

type serviceValue struct {
	VIP      uint32 // 4 bytes
	Port     uint16 // 2
	Protocol uint8 // 1
	LBMAC    [6]byte // 6
	Padding [3]byte // adding 3 byte padding to make it 16 bytes 
}

func LoadObject(path string) (*ebpf.Collection, error) {
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		return nil , fmt.Errorf("create eBPF collection : %w", err)
	}

	collec, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("create eBPF collection: %w", err)
	}
	return collec, nil
}

// convert IPv4 -> uint32

func ipv4ToUint32(ip net.IP) (uint32, error) {
	ipv4 := ip.To4()
	if ipv4 == nil {
		return 0, fmt.Errorf("invalid IPv4 address: %v", ip)
	}
	return binary.NativeEndian.Uint32(ipv4), nil
}

// covert Port -> uint16
func portToUint16(port uint16) uint16 {
	val := []byte{byte(port >> 8), byte(port)}
	return binary.NativeEndian.Uint16(val)
}

// Populate the BPF maps

func ConfigureMaps(collec *ebpf.Collection, service Service, backends []Backend) error {
	if len(backends) == 0 || len(backends) > maxBackends {
		return fmt.Errorf("backend count must be between 1 and %d", maxBackends)
	}
	servicesMap := collec.Maps["services"]
	backendsMap := collec.Maps["backends"]
	countMap := collec.Maps["backend_count"]
	counterMap := collec.Maps["rr_counter"]

	if servicesMap == nil || backendsMap == nil ||
		countMap == nil || counterMap == nil {
			return fmt.Errorf("required BPF maps are missing")
		}
	zero := uint32(0)

	// configure service
	vip, err := ipv4ToUint32(service.VIP)
	if err != nil {
		return err
	}

	if len(service.LBMAC) != 6 {
		return fmt.Errorf("LB MAC address must be 6 bytes")
	}

	if service.Protocol != 6 {
		return fmt.Errorf("this implementation currently supports TCP only")
	}

	var svc serviceValue
	svc.VIP = vip
	svc.Port = portToUint16(service.Port)
	svc.Protocol = service.Protocol
	copy(svc.LBMAC[:], service.LBMAC)

	if err := servicesMap.Put(&zero, &svc); err != nil {
		return fmt.Errorf("populate services map: %w", err)
	}

	// configure backends

	for i, backend := range backends {
		ip, err := ipv4ToUint32(backend.IP)
		if err != nil {
			return err
		}

		if len(backend.MAC) != 6 {
			return fmt.Errorf("backend %d Mac address must be 6 bytes", i)
		}

		var value backendValue
		value.IP = ip
		value.ID = backend.ID
		copy(value.MAC[:], backend.MAC)

		idx := uint32(i)
		if err := backendsMap.Put(&idx, &value); err != nil {
			return fmt.Errorf("populate backend %d: %w", i, err)
		}
	}

	// Configure backendCount

	count := uint32(len(backends))

	if err := countMap.Put(&zero, &count); err != nil {
		return fmt.Errorf("populate backend_count: %w", err)
	}

	// reset the rr counter

	counter := uint32(0);

	if err := counterMap.Put(&zero, &counter); err != nil {
		return fmt.Errorf("initialize rr_counter: %w", err)
	}
	return nil
}
