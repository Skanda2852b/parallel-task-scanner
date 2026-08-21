package scan

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

// ArpEntry represents a single ARP table entry from the system.
type ArpEntry struct {
	IP  netip.Addr
	MAC string
}

// ReadARPTable reads the system ARP cache from /proc/net/arp (Linux).
// This is passive — no packets are sent — and reveals all devices
// that have communicated recently on the local network.
// ARP entries bypass Windows Firewall because ARP works at Layer 2.
func ReadARPTable() ([]ArpEntry, error) {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return nil, fmt.Errorf("open /proc/net/arp: %w", err)
	}
	defer f.Close()

	var entries []ArpEntry
	scanner := bufio.NewScanner(f)
	// Skip header line
	scanner.Scan()
	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		// Format: IP address  HW type  Flags  HW address  Mask  Device
		if len(fields) < 6 {
			continue
		}
		ipStr := fields[0]
		mac := fields[3]
		flags := fields[2]

		// Skip incomplete (0x0) entries
		if flags == "0x0" || mac == "00:00:00:00:00:00" {
			continue
		}

		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			continue
		}
		entries = append(entries, ArpEntry{IP: addr, MAC: mac})
	}
	return entries, scanner.Err()
}

// ARPTableSet returns a set of IPs found in the ARP table.
func ARPTableSet() map[netip.Addr]bool {
	entries, err := ReadARPTable()
	set := make(map[netip.Addr]bool)
	if err != nil {
		return set
	}
	for _, e := range entries {
		set[e.IP] = true
	}
	return set
}
