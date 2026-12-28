package bckend

import "net"

type Status uint8

const (
	StatusUnknown Status = iota //0
	StatusHealthy //1
	StatusUnhealthy //2
)

type Backend struct {
	ID uint32
	IP net.IP
	MAC net.HardwareAddr
}

type BackendValue struct {
	IP  uint32
	ID  uint32
	MAC [6]byte
	Padding [2]byte; // padding to match the C struct size(16 bytes)
}


