package main

import (
    "context"
    "flag"
    "fmt"
    "log"
    "os"
    "os/signal"
    "parallel-task-scanner/internal/scan"
    "time"
)

func main() {
    // CLI flags
    auto := flag.Bool("auto", false, "auto-detect local network interface and scan subnet (like Angry IP Scanner)")
    target := flag.String("target", "", "CIDR, range, single IP, or file with targets (leave empty to auto-detect)")
    ports := flag.String("ports", "22,80,443,3306,5432,6379,8080,8443", "port range (e.g. 80,443,1-1000)")
    workers := flag.Int("workers", 200, "number of concurrent workers")
    timeout := flag.Duration("timeout", 500*time.Millisecond, "per-probe timeout")
    rateLimit := flag.Int("rate", 0, "max probes per second (0 = unlimited)")
    aliveOnly := flag.Bool("alive-only", true, "only show alive hosts in results table (hide unreachable)")
    exportCSV := flag.String("export", "", "export results to file (auto-detects .txt, .html, .json, .csv by extension)")
    exportJSON := flag.String("export-json", "", "export results to JSON file")
    exportTXT := flag.String("export-txt", "", "export results to text report file (.txt)")
    exportHTML := flag.String("export-html", "", "export results to HTML report file (.html)")
    flag.Parse()

    // Auto-detect if no target provided or -auto flag set
    autoDetect := *auto || *target == ""

    // Create scanner config
    cfg := scan.Config{
        Targets:    *target,
        Ports:      *ports,
        Workers:    *workers,
        Timeout:    *timeout,
        RateLimit:  *rateLimit,
        ExportCSV:  *exportCSV,
        ExportJSON: *exportJSON,
        ExportTXT:  *exportTXT,
        ExportHTML: *exportHTML,
        AutoDetect: autoDetect,
        AliveOnly:  *aliveOnly,
    }

    // Context with cancellation on Ctrl+C
    ctx, cancel := context.WithCancel(context.Background())
    defer cancel()

    sigCh := make(chan os.Signal, 1)
    signal.Notify(sigCh, os.Interrupt)
    go func() {
        <-sigCh
        fmt.Println("\nReceived interrupt, gracefully shutting down...")
        cancel()
    }()

    // Run scanner
    if err := scan.Run(ctx, cfg); err != nil {
        log.Fatalf("Scan failed: %v", err)
    }
}

