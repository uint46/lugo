package main

import (
	"log"
	"lugo/internal/xdp"
	"net"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	collec, err := xdp.LoadObject("bpf/lb.o") 
	if err != nil {
		log.Fatal(err)
	}
	defer collec.Close()

	service := xdp.Service {
		VIP : net.ParseIP("10.0.0.100"),
		Port : 8000,
		Protocol: 6,
		LBMAC: net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
	}

	backends := []xdp.Backend {
		{
			ID: 0,
			IP: net.ParseIP("10.0.0.2"),
			MAC: net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		},
		{
			ID: 1,
			IP: net.ParseIP("10.0.0.3"),
			MAC: net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x03},
		},
	}

	if err := xdp.ConfigureMaps(collec, service, backends); err != nil {
		log.Fatal(err)
	}

	xdpLink, err := xdp.Attach("veth-lb", collec) 
	if err != nil {
		log.Fatal(err)
	}
	defer xdpLink.Close()



	log.Println("XDP program attached successfully")
	log.Println("BPF object loaded")
	log.Println("BPF maps populated successfully :)")
	log.Println("Press Ctrl+C to exit....")

	// keep the connection alive while inspecting maps
	sig := make(chan os.Signal, 1) 
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig


}
