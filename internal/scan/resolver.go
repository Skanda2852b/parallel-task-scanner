package scan

import (
    "context"
    "net"
    "net/netip"
    "sync"
    "time"
)

// Resolver cache for reverse lookups.
type Resolver struct {
    mu    sync.RWMutex
    cache map[netip.Addr]string
}

func NewResolver() *Resolver {
    return &Resolver{cache: make(map[netip.Addr]string)}
}

// Resolve returns the hostname for an IP, using cache if available.
func (r *Resolver) Resolve(ctx context.Context, ip netip.Addr) string {
    r.mu.RLock()
    if name, ok := r.cache[ip]; ok {
        r.mu.RUnlock()
        return name
    }
    r.mu.RUnlock()

    // Do reverse lookup with timeout
    ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
    defer cancel()
    names, err := net.DefaultResolver.LookupAddr(ctx, ip.String())
    var result string
    if err == nil && len(names) > 0 {
        result = names[0]
    } else {
        result = ""
    }
    r.mu.Lock()
    r.cache[ip] = result
    r.mu.Unlock()
    return result
}
