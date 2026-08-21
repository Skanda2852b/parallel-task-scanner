package scan

import (
    "context"
    "fmt"
    "net"
    "net/netip"
    "sync"
    "time"

    "golang.org/x/net/icmp"
    "golang.org/x/net/ipv4"
)

type DiscoveryConfig struct {
    Timeout   time.Duration
    RateLimit int // max probes per second, 0 = unlimited
    Workers   int
}

// DiscoverHosts probes each IP, sends alive ones to the output channel,
// and records all host statuses (including unreachable) in the ResultStore.
func DiscoverHosts(ctx context.Context, ips []netip.Addr, cfg DiscoveryConfig, out chan<- netip.Addr, results *ResultStore) {
    if len(ips) == 0 {
        return
    }

    // Pre-load ARP table for passive discovery of Windows/firewalled devices
    arpSet := ARPTableSet()

    // Rate limiter
    limiter := NewRateLimiter(cfg.RateLimit)

    // Resolver for hostnames
    resolver := NewResolver()

    // Worker pool
    wg := sync.WaitGroup{}
    work := make(chan netip.Addr, len(ips))

    // Start workers
    workers := cfg.Workers
    if workers < 1 {
        workers = 1
    }
    wg.Add(workers)
    for i := 0; i < workers; i++ {
        go func() {
            defer wg.Done()
            for ip := range work {
                if err := limiter.Wait(ctx); err != nil {
                    return
                }
                alive, ping := ProbeHost(ctx, ip, cfg.Timeout, arpSet)
                hostname := ""
                if alive {
                    hostname = resolver.Resolve(ctx, ip)
                }
                results.TrackHost(ip, alive, ping, hostname)
                if alive {
                    select {
                    case out <- ip:
                    case <-ctx.Done():
                        return
                    }
                }
            }
        }()
    }

    // Feed IPs
    for _, ip := range ips {
        select {
        case work <- ip:
        case <-ctx.Done():
            close(work)
            wg.Wait()
            return
        }
    }
    close(work)
    wg.Wait()
}

// ProbeHost checks if a host is alive and returns the ping latency.
// Returns (alive bool, latency time.Duration). Latency is -1 if unreachable.
// Uses ARP cache (passive, bypasses firewalls) + ICMP + Windows/Linux TCP ports.
func ProbeHost(ctx context.Context, ip netip.Addr, timeout time.Duration, arpSet map[netip.Addr]bool) (bool, time.Duration) {
    // 1. Check ARP table — works for all OS types including Windows behind firewalls.
    //    ARP operates at Layer 2 and cannot be blocked by software firewalls.
    if arpSet[ip] {
        return true, 0
    }

    // 2. Try ICMP ping
    start := time.Now()
    if icmpPing(ctx, ip, timeout) {
        return true, time.Since(start)
    }

    // 3. TCP probe — try common ports across Linux, Windows, and macOS:
    //    80/443 (web), 22 (SSH/Linux), 8080 (dev),
    //    445 (SMB/Windows shares), 135 (RPC/Windows), 139 (NetBIOS/Windows),
    //    3389 (RDP/Windows Remote Desktop)
    windowsPorts := []int{80, 443, 22, 8080, 445, 135, 139, 3389}
    for _, port := range windowsPorts {
        start = time.Now()
        if tcpConnect(ctx, ip, port, timeout) {
            return true, time.Since(start)
        }
    }
    return false, -1
}

// IsHostAlive attempts ICMP echo, then TCP connect to port 80 and 443.
func IsHostAlive(ctx context.Context, ip netip.Addr, timeout time.Duration) bool {
    alive, _ := ProbeHost(ctx, ip, timeout, map[netip.Addr]bool{})
    return alive
}

func icmpPing(ctx context.Context, ip netip.Addr, timeout time.Duration) bool {
    // Use x/net/icmp to send echo request
    // This requires raw socket, which may need root/admin.
    // For portability, we'll implement but ignore errors.
    // We'll attempt only for IPv4.
    if !ip.Is4() {
        return false
    }
    conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
    if err != nil {
        return false
    }
    defer conn.Close()

    // Build echo request
    msg := icmp.Message{
        Type: ipv4.ICMPTypeEcho,
        Code: 0,
        Body: &icmp.Echo{
            ID:   1,
            Seq:  1,
            Data: []byte("HELLO"),
        },
    }
    b, err := msg.Marshal(nil)
    if err != nil {
        return false
    }

    // Send
    dst := net.IPAddr{IP: ip.AsSlice()}
    if _, err := conn.WriteTo(b, &dst); err != nil {
        return false
    }

    // Receive reply with timeout
    conn.SetReadDeadline(time.Now().Add(timeout))
    reply := make([]byte, 1500)
    n, _, err := conn.ReadFrom(reply)
    if err != nil {
        return false
    }
    // Parse reply
    rm, err := icmp.ParseMessage(ipv4.ICMPTypeEchoReply.Protocol(), reply[:n])
    if err != nil {
        return false
    }
    if rm.Type == ipv4.ICMPTypeEchoReply {
        return true
    }
    return false
}

func tcpConnect(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) bool {
    ctx, cancel := context.WithTimeout(ctx, timeout)
    defer cancel()
    dialer := net.Dialer{}
    conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), fmt.Sprint(port)))
    if err != nil {
        return false
    }
    conn.Close()
    return true
}

