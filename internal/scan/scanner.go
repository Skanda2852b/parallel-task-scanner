package scan

import (
    "context"
    "fmt"
    "net/netip"
    "sync"
    "time"
)

// Config holds user-provided scan parameters.
type Config struct {
    Targets    string
    Ports      string
    Workers    int
    Timeout    time.Duration
    RateLimit  int
    ExportCSV  string
    ExportJSON string
    ExportTXT  string
    ExportHTML string
    AutoDetect bool // auto-detect local network interface and CIDR
    AliveOnly  bool // only show alive hosts in the output table
}

// Run performs the complete scan.
func Run(ctx context.Context, cfg Config) error {
    // 0. Auto-detect local network if no target specified or -auto flag set
    if cfg.Targets == "" || cfg.AutoDetect {
        info, err := DetectLocalNetwork()
        if err != nil {
            return fmt.Errorf("auto-detect network: %w", err)
        }
        fmt.Printf("[+] Detected Interface: %s\n", info.InterfaceName)
        fmt.Printf("[+] Local IP:           %s\n", info.LocalIP)
        fmt.Printf("[+] Scanning Network:   %s\n", info.CIDR)

        // Show ARP-cached devices as a fast preview
        arpEntries, _ := ReadARPTable()
        if len(arpEntries) > 0 {
            fmt.Printf("[+] ARP Cache Preview:  %d recently seen device(s) — will be included\n", len(arpEntries))
        }
        fmt.Println()
        cfg.Targets = info.CIDR
    }

    // 1. Parse target list
    ips, err := ParseTargets(cfg.Targets)
    if err != nil {
        return fmt.Errorf("target parsing: %w", err)
    }
    if len(ips) == 0 {
        return fmt.Errorf("no targets to scan")
    }

    // 2. Parse port list
    portList, err := ParsePorts(cfg.Ports)
    if err != nil {
        return fmt.Errorf("port parsing: %w", err)
    }
    if len(portList) == 0 {
        return fmt.Errorf("no ports to scan")
    }

    // 3. Prepare result storage
    results := NewResultStore()

    // 4. Start progress reporter
    progress := NewProgressReporter(results, len(ips), len(portList))
    go progress.Run(ctx)

    // 5. Host discovery phase — now also tracks unreachable hosts
    aliveCh := make(chan netip.Addr, 100)
    var wgDisc sync.WaitGroup
    discCfg := DiscoveryConfig{
        Timeout:   cfg.Timeout,
        RateLimit: cfg.RateLimit,
        Workers:   cfg.Workers,
    }
    wgDisc.Add(1)
    go func() {
        defer wgDisc.Done()
        defer close(aliveCh)
        DiscoverHosts(ctx, ips, discCfg, aliveCh, results)
    }()

    // 6. Port scanning phase (runs concurrently with discovery)
    portCfg := PortScanConfig{
        Ports:     portList,
        Timeout:   cfg.Timeout,
        RateLimit: cfg.RateLimit,
        Workers:   cfg.Workers,
    }
    portWorkers := cfg.Workers
    if portWorkers < 1 {
        portWorkers = 1
    }
    hostCh := make(chan netip.Addr, 100)
    var wgPort sync.WaitGroup
    wgPort.Add(portWorkers)
    for i := 0; i < portWorkers; i++ {
        go func() {
            defer wgPort.Done()
            for host := range hostCh {
                ScanHostPorts(ctx, host, portCfg, results)
            }
        }()
    }

    // Bridge from aliveCh to hostCh
    go func() {
        defer close(hostCh)
        for alive := range aliveCh {
            select {
            case hostCh <- alive:
            case <-ctx.Done():
                return
            }
        }
    }()

    // Wait for discovery to finish and port scanning to finish
    wgDisc.Wait()
    wgPort.Wait()
    progress.Stop()

    // 7. Print color-coded Angry IP Scanner-style table
    results.PrintColorTable(cfg.AliveOnly)

    // 8. Export results
    if err := ExportResults(cfg.ExportCSV, cfg.ExportJSON, cfg.ExportTXT, cfg.ExportHTML, results); err != nil {
        return fmt.Errorf("export: %w", err)
    }

    if cfg.ExportCSV != "" || cfg.ExportJSON != "" || cfg.ExportTXT != "" || cfg.ExportHTML != "" {
        fmt.Println("[+] Results exported successfully.")
    }

    return nil
}

