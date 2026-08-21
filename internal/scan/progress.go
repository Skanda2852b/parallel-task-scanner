package scan

import (
    "context"
    "fmt"
    "sync"
    "time"
)

type ProgressReporter struct {
    results    *ResultStore
    totalIPs   int
    totalPorts int
    done       chan struct{}
    mu         sync.Mutex
    stopped    bool
}

func NewProgressReporter(rs *ResultStore, totalIPs, totalPorts int) *ProgressReporter {
    return &ProgressReporter{
        results:    rs,
        totalIPs:   totalIPs,
        totalPorts: totalPorts,
        done:       make(chan struct{}),
    }
}

func (p *ProgressReporter) Run(ctx context.Context) {
    startTime := time.Now()
    ticker := time.NewTicker(1 * time.Second)
    defer ticker.Stop()
    for {
        select {
        case <-ticker.C:
            p.print(startTime)
        case <-p.done:
            return
        case <-ctx.Done():
            return
        }
    }
}

func (p *ProgressReporter) print(startTime time.Time) {
    p.mu.Lock()
    if p.stopped {
        p.mu.Unlock()
        return
    }
    p.mu.Unlock()
    live := p.results.LiveHosts()
    open := p.results.OpenPorts()
    // Clear line and print
    fmt.Printf("\rLive hosts: %d/%d  |  Open ports: %d  |  Elapsed: %v",
        live, p.totalIPs, open, time.Since(startTime))
}

func (p *ProgressReporter) Stop() {
    p.mu.Lock()
    defer p.mu.Unlock()
    if !p.stopped {
        p.stopped = true
        close(p.done)
        fmt.Println() // newline after progress line
    }
}
