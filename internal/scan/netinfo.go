package scan

import (
	"fmt"
	"net"
	"net/netip"
)

// LocalNetworkInfo holds detected interface details.
type LocalNetworkInfo struct {
	InterfaceName string
	LocalIP       netip.Addr
	CIDR          string
}

// DetectLocalNetwork finds the first non-loopback IPv4 interface
// that has a valid unicast address and returns its network CIDR.
func DetectLocalNetwork() (*LocalNetworkInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("listing interfaces: %w", err)
	}

	for _, iface := range ifaces {
		// Skip loopback, down, and point-to-point interfaces
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if iface.Flags&net.FlagUp == 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			var ipNet *net.IPNet
			switch v := addr.(type) {
			case *net.IPNet:
				ipNet = v
			case *net.IPAddr:
				ipNet = &net.IPNet{IP: v.IP, Mask: v.IP.DefaultMask()}
			}

			if ipNet == nil {
				continue
			}

			// Only IPv4 unicast
			ip4 := ipNet.IP.To4()
			if ip4 == nil {
				continue
			}

			localAddr, ok := netip.AddrFromSlice(ip4)
			if !ok {
				continue
			}
			localAddr = localAddr.Unmap()

			// Build network CIDR string (e.g. 192.168.1.0/24)
			maskOnes, _ := ipNet.Mask.Size()
			networkIP := ip4.Mask(ipNet.Mask)
			cidr := fmt.Sprintf("%d.%d.%d.%d/%d",
				networkIP[0], networkIP[1], networkIP[2], networkIP[3], maskOnes)

			return &LocalNetworkInfo{
				InterfaceName: iface.Name,
				LocalIP:       localAddr,
				CIDR:          cidr,
			}, nil
		}
	}

	return nil, fmt.Errorf("no active non-loopback IPv4 network interface found")
}
