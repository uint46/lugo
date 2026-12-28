package cmd

import (
	"fmt"
	"lugo/internal/bckend"
	"lugo/internal/xdp"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
)

var (
	iface    string
	vIP      string
	port     int
	lbMAC    string
	object   string
	backends []string
)

func init() {

	versionCmd.Flags().StringVar(&iface, "interface", "", "Network interface to attach to")
	versionCmd.Flags().StringVar(&vIP, "vip", "", "Virtual IP address")
	versionCmd.Flags().IntVar(&port, "port", 0, "TCP service port")
	versionCmd.Flags().StringVar(&lbMAC, "lbmac", "", "MAC addr of the load balancer")
	versionCmd.Flags().StringVar(&object, "object", "bpf/lb.o", "compiled BPF object path")
	versionCmd.Flags().StringArrayVar(&backends, "backend", nil , "backend in IP,MAC format; repeat for each backend")
	

	_ = versionCmd.MarkFlagRequired("interface")
	_ = versionCmd.MarkFlagRequired("vip")
	_ = versionCmd.MarkFlagRequired("port")
	_ = versionCmd.MarkFlagRequired("lb-mac")
	_ = versionCmd.MarkFlagRequired("backend")

	rootCmd.AddCommand(versionCmd)
}

var versionCmd = &cobra.Command{
	Use:   "run ",
	Short: "run lugo on a network interface",
	RunE: func(cmd *cobra.Command, args []string) error {
		vip := net.ParseIP(vIP)
		if vip == nil || vip.To4() == nil {
			return fmt.Errorf("VIP must be a valid IPv4 address!")
		}

		if port > 1 || port > 65535 {
			return fmt.Errorf("Port number is invalid")
		}

		lbmac, err := net.ParseMAC(lbMAC)
		if err != nil || len(lbMAC) != 6 {
			return fmt.Errorf("Load balancer MAC should be a valid 6 byte address")
		}

		if len(backends) == 0 || len(backends) > 64 {
			return fmt.Errorf("Provide between 1 and 64 backends")
		}

		parsedBackends := make([]bckend.Backend, 0, len(backends))
		for i, value := range backends {
			ipText, macText, ok := strings.Cut(value, ",")
			if !ok || ipText == "" || macText == "" {
				return fmt.Errorf("backend %q must use IP,MAC format", value)
			}

			ip := net.ParseIP(ipText)
			if ip == nil || ip.To4() == nil {
				return fmt.Errorf("backend %d IP must be a valid IPv4 address", i+1)
			}

			mac, err := net.ParseMAC(macText)
			if err != nil || len(mac) != 6 {
				return fmt.Errorf("backend %d MAC must be a valid 6-byte MAC address", i+1)
			}

			parsedBackends = append(parsedBackends, bckend.Backend{
				ID:  uint32(i),
				IP:  ip,
				MAC: mac,
			})
		}
		// only load the obj after the validation succeeds
		collection, err := xdp.LoadObject(object)
		if err != nil {
			return err
		}
		defer collection.Close()

		service := xdp.Service{
			VIP:      vip,
			Port:     uint16(port),
			Protocol: 6, // TCP
			LBMAC:    lbmac,
		}

		if err := xdp.ConfigureMaps(collection, service, parsedBackends); err != nil {
			return err
		}

		link, err := xdp.Attach(iface, collection)
		if err != nil {
			return err
		}
		defer link.Close()

		fmt.Printf("Lugo is running on %s for %s:%d", iface, vIP, port)
		fmt.Println("Press Crtl + C to stop.....")

		//shutdown gracefully
		ctx, stop := signal.NotifyContext(
			cmd.Context(),
			os.Interrupt,
			syscall.SIGTERM,
		)

		defer stop()

		<-ctx.Done()
		fmt.Println("Stopping Lugo....")
		return nil
	},
}
