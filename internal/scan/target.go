package scan

import (
    "bufio"
    "fmt"
    "net/netip"
    "os"
    "strconv"
    "strings"
)

// ParseTargets expands a target specification into a list of IP addresses.
func ParseTargets(spec string) ([]netip.Addr, error) {
    // If it looks like a file path, try reading it
    if strings.HasSuffix(spec, ".txt") {
        if _, err := os.Stat(spec); err == nil {
            return parseFile(spec)
        }
    }
    // Try CIDR
    if strings.Contains(spec, "/") {
        prefix, err := netip.ParsePrefix(spec)
        if err == nil {
            var ips []netip.Addr
            masked := prefix.Masked()
            isIPv4Subnet := prefix.Addr().Is4() && prefix.Bits() <= 30
            for addr := prefix.Addr(); prefix.Contains(addr); addr = addr.Next() {
                if isIPv4Subnet {
                    // Skip network ID (first IP) and broadcast ID (last IP)
                    if addr == masked.Addr() || !prefix.Contains(addr.Next()) {
                        continue
                    }
                }
                ips = append(ips, addr)
            }
            return ips, nil
        }
    }
    // Try hyphenated range (192.168.1.1-10 or 192.168.1.1-192.168.1.254)
    if strings.Contains(spec, "-") {
        return parseRange(spec)
    }
    // Try single IP
    if addr, err := netip.ParseAddr(spec); err == nil {
        return []netip.Addr{addr}, nil
    }
    return nil, fmt.Errorf("unable to parse target: %s", spec)
}

func parseFile(filename string) ([]netip.Addr, error) {
    f, err := os.Open(filename)
    if err != nil {
        return nil, err
    }
    defer f.Close()
    scanner := bufio.NewScanner(f)
    var ips []netip.Addr
    for scanner.Scan() {
        line := strings.TrimSpace(scanner.Text())
        if line == "" || strings.HasPrefix(line, "#") {
            continue
        }
        if addr, err := netip.ParseAddr(line); err == nil {
            ips = append(ips, addr)
        } else {
            return nil, fmt.Errorf("invalid IP in file: %s", line)
        }
    }
    return ips, scanner.Err()
}

func parseRange(spec string) ([]netip.Addr, error) {
    parts := strings.Split(spec, "-")
    if len(parts) != 2 {
        return nil, fmt.Errorf("invalid range format: %s", spec)
    }
    baseIP := strings.TrimSpace(parts[0])
    endStr := strings.TrimSpace(parts[1])

    // Try to parse end as integer (last octet)
    endOctet, err := strconv.Atoi(endStr)
    if err == nil {
        // It's a short form like 192.168.1.1-254
        lastDot := strings.LastIndex(baseIP, ".")
        if lastDot == -1 {
            return nil, fmt.Errorf("invalid base IP: %s", baseIP)
        }
        base := baseIP[:lastDot+1]
        // Extract start octet from baseIP
        startStr := baseIP[lastDot+1:]
        startOctet, err := strconv.Atoi(startStr)
        if err != nil {
            return nil, fmt.Errorf("invalid base IP octet: %s", baseIP)
        }
        var ips []netip.Addr
        for octet := startOctet; octet <= endOctet; octet++ {
            ipStr := fmt.Sprintf("%s%d", base, octet)
            if addr, err := netip.ParseAddr(ipStr); err == nil {
                ips = append(ips, addr)
            } else {
                return nil, err
            }
        }
        return ips, nil
    }

    // Full IP range like 192.168.1.1-192.168.1.254
    startIP, err1 := netip.ParseAddr(baseIP)
    endIP, err2 := netip.ParseAddr(endStr)
    if err1 == nil && err2 == nil {
        if startIP.Compare(endIP) > 0 {
            return nil, fmt.Errorf("start IP > end IP")
        }
        var ips []netip.Addr
        for addr := startIP; addr.Compare(endIP) <= 0; addr = addr.Next() {
            ips = append(ips, addr)
        }
        return ips, nil
    }
    return nil, fmt.Errorf("invalid range: %s", spec)
}
