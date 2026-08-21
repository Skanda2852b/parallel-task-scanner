package scan

import (
    "context"
    "fmt"
    "net"
    "net/netip"
    "sync"
    "time"
)

type PortScanConfig struct {
    Ports     []int
    Timeout   time.Duration
    RateLimit int
    Workers   int
}

// ScanHostPorts scans all ports for a single host and records results.
func ScanHostPorts(ctx context.Context, host netip.Addr, cfg PortScanConfig, results *ResultStore) {
    maxPerHost := 50 // avoid too many sockets per host
    sem := make(chan struct{}, maxPerHost)
    limiter := NewRateLimiter(cfg.RateLimit)
    var wg sync.WaitGroup
    for _, port := range cfg.Ports {
        select {
        case <-ctx.Done():
            return
        default:
        }
        wg.Add(1)
        sem <- struct{}{} // acquire
        go func(p int) {
            defer wg.Done()
            defer func() { <-sem }() // release
            if err := limiter.Wait(ctx); err != nil {
                return
            }
            if open, banner := ProbePort(ctx, host, p, cfg.Timeout); open {
                service := WellKnownService(p)
                results.AddResult(host, p, service, banner)
            }
        }(port)
    }
    wg.Wait()
}

// ProbePort attempts a TCP connect to the given port and probes the service.
func ProbePort(ctx context.Context, host netip.Addr, port int, timeout time.Duration) (bool, string) {
	_, banner, verified := ProbeService(ctx, host, port, timeout)
	if verified {
		return true, banner
	}
	// For well-known service ports, if active probe fails, don't fall back to passive
	// because firewalls often accept TCP but don't run the actual service.
	if isWellKnownServicePort(port) {
		return false, ""
	}
	// For unknown ports, fall back to passive banner grab
	open, banner := passiveProbePort(ctx, host, port, timeout)
	if open && banner != "" {
		return true, banner
	}
	return false, ""
}

func isWellKnownServicePort(port int) bool {
	switch port {
	case 21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 3389, 5432, 6379, 8080, 8443:
		return true
	default:
		return false
	}
}

// passiveProbePort does a simple TCP connect and passive banner grab.
func passiveProbePort(ctx context.Context, host netip.Addr, port int, timeout time.Duration) (bool, string) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host.String(), fmt.Sprint(port)))
	if err != nil {
		return false, ""
	}
	defer conn.Close()
	banner := ReadBannerFromConn(conn, timeout)
	return true, banner
}

// IsPortOpen attempts a TCP connect to the given port.
func IsPortOpen(ctx context.Context, host netip.Addr, port int, timeout time.Duration) bool {
    open, _ := ProbePort(ctx, host, port, timeout)
    return open
}
