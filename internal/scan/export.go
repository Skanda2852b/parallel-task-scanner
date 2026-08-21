package scan

import (
    "encoding/csv"
    "encoding/json"
    "fmt"
    "net/netip"
    "os"
    "sort"
    "strconv"
    "strings"
    "sync"
    "text/tabwriter"
    "time"
)

// ANSI color codes for terminal output.
const (
    colorReset  = "\033[0m"
    colorRed    = "\033[31m"
    colorGreen  = "\033[32m"
    colorYellow = "\033[33m"
    colorCyan   = "\033[36m"
    colorBold   = "\033[1m"
)

// HostStatus tracks per-host scan state.
type HostStatus struct {
    Alive    bool
    Ping     time.Duration // -1 if unreachable
    Hostname string
}

// ResultStore holds all scan results.
type ResultStore struct {
    mu       sync.RWMutex
    entries  map[netip.Addr]map[int]ResultEntry
    allHosts map[netip.Addr]*HostStatus // all probed IPs
}

type ResultEntry struct {
    Port    int
    Service string
    Banner  string
}

type FlatResult struct {
    IP      netip.Addr
    Port    int
    Service string
    Banner  string
}

func NewResultStore() *ResultStore {
    return &ResultStore{
        entries:  make(map[netip.Addr]map[int]ResultEntry),
        allHosts: make(map[netip.Addr]*HostStatus),
    }
}

// TrackHost records a probed IP as alive or unreachable.
func (rs *ResultStore) TrackHost(ip netip.Addr, alive bool, ping time.Duration, hostname string) {
    rs.mu.Lock()
    defer rs.mu.Unlock()
    rs.allHosts[ip] = &HostStatus{Alive: alive, Ping: ping, Hostname: hostname}
}

// AllHosts returns all tracked IPs sorted.
func (rs *ResultStore) AllHosts() []netip.Addr {
    rs.mu.RLock()
    defer rs.mu.RUnlock()
    addrs := make([]netip.Addr, 0, len(rs.allHosts))
    for ip := range rs.allHosts {
        addrs = append(addrs, ip)
    }
    sort.Slice(addrs, func(i, j int) bool {
        return addrs[i].Compare(addrs[j]) < 0
    })
    return addrs
}

// HostInfo returns the HostStatus for a given IP.
func (rs *ResultStore) HostInfo(ip netip.Addr) *HostStatus {
    rs.mu.RLock()
    defer rs.mu.RUnlock()
    return rs.allHosts[ip]
}

func (rs *ResultStore) AddResult(ip netip.Addr, port int, service, banner string) {
    rs.mu.Lock()
    defer rs.mu.Unlock()
    if _, ok := rs.entries[ip]; !ok {
        rs.entries[ip] = make(map[int]ResultEntry)
    }
    rs.entries[ip][port] = ResultEntry{Port: port, Service: service, Banner: banner}
}

func (rs *ResultStore) LiveHosts() int {
    rs.mu.RLock()
    defer rs.mu.RUnlock()
    return len(rs.entries)
}

func (rs *ResultStore) OpenPorts() int {
    rs.mu.RLock()
    defer rs.mu.RUnlock()
    count := 0
    for _, ports := range rs.entries {
        count += len(ports)
    }
    return count
}

// AllResults returns all discovered open ports sorted by IP and Port.
func (rs *ResultStore) AllResults() []FlatResult {
    rs.mu.RLock()
    defer rs.mu.RUnlock()

    var results []FlatResult
    for ip, ports := range rs.entries {
        for port, entry := range ports {
            results = append(results, FlatResult{
                IP:      ip,
                Port:    port,
                Service: entry.Service,
                Banner:  entry.Banner,
            })
        }
    }

    sort.Slice(results, func(i, j int) bool {
        cmp := results[i].IP.Compare(results[j].IP)
        if cmp != 0 {
            return cmp < 0
        }
        return results[i].Port < results[j].Port
    })

    return results
}

// PrintResults prints a formatted table of all discovered open ports to stdout.
func (rs *ResultStore) PrintResults() {
    results := rs.AllResults()
    if len(results) == 0 {
        fmt.Println("\nNo open ports found.")
        return
    }

    fmt.Printf("\nOpen Ports (%d total):\n", len(results))
    w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
    fmt.Fprintln(w, "IP ADDRESS\tPORT\tSERVICE\tBANNER")
    fmt.Fprintln(w, "----------\t----\t-------\t------")
    for _, r := range results {
        banner := r.Banner
        banner = strings.ReplaceAll(banner, "\r", "")
        banner = strings.ReplaceAll(banner, "\n", " ")
        banner = strings.TrimSpace(banner)
        if len(banner) > 50 {
            banner = banner[:47] + "..."
        }
        fmt.Fprintf(w, "%s\t%d\t%s\t%s\n", r.IP, r.Port, r.Service, banner)
    }
    w.Flush()
}

// PrintColorTable prints an Angry IP Scanner-style color-coded host table.
// Green = alive with open ports, Yellow = alive but no open ports, Red = unreachable.
// When aliveOnly is true, unreachable hosts are hidden from the output.
func (rs *ResultStore) PrintColorTable(aliveOnly bool) {
    hosts := rs.AllHosts()
    if len(hosts) == 0 {
        fmt.Println("\nNo hosts tracked.")
        return
    }

    rs.mu.RLock()
    defer rs.mu.RUnlock()

    alive := 0
    closed := 0
    for _, h := range rs.allHosts {
        if h.Alive {
            alive++
        } else {
            closed++
        }
    }

    fmt.Println()
    fmt.Printf("%s%s Network Scan Results %s\n", colorBold, colorCyan, colorReset)
    fmt.Println(strings.Repeat("═", 90))
    fmt.Printf("  %s●%s Alive: %s%d%s   %s●%s Unreachable: %s%d%s   %s●%s Total Scanned: %s%d%s",
        colorGreen, colorReset, colorBold, alive, colorReset,
        colorRed, colorReset, colorBold, closed, colorReset,
        colorYellow, colorReset, colorBold, len(hosts), colorReset,
    )
    if aliveOnly {
        fmt.Printf("   %s(showing alive hosts only)%s", colorCyan, colorReset)
    }
    fmt.Println()
    fmt.Println(strings.Repeat("─", 90))

    // Header
    header := fmt.Sprintf("%-18s %-8s %-30s %-6s %s", "IP ADDRESS", "PING", "HOSTNAME", "PORTS", "STATUS")
    fmt.Printf("%s%s%s\n", colorBold, header, colorReset)
    fmt.Println(strings.Repeat("─", 90))

    for _, ip := range hosts {
        status := rs.allHosts[ip]
        if status == nil {
            continue
        }

        // Skip unreachable hosts when aliveOnly is set
        if aliveOnly && !status.Alive {
            continue
        }

        // Ping column
        pingStr := "timeout"
        if status.Alive && status.Ping == 0 {
            pingStr = "<1ms (ARP)"
        } else if status.Alive && status.Ping > 0 {
            pingStr = fmt.Sprintf("%v", status.Ping.Round(time.Millisecond))
        }

        // Hostname column
        hostname := status.Hostname
        if hostname == "" {
            hostname = "N/A"
        }
        if len(hostname) > 28 {
            hostname = hostname[:25] + "..."
        }

        // Ports column
        openPorts := rs.entries[ip]
        portStrs := []string{}
        for port, entry := range openPorts {
            portStrs = append(portStrs, fmt.Sprintf("%d/%s", port, entry.Service))
        }
        sort.Strings(portStrs)
        portsDisplay := strings.Join(portStrs, ", ")
        if portsDisplay == "" {
            portsDisplay = "none"
        }
        if len(portsDisplay) > 30 {
            portsDisplay = portsDisplay[:27] + "..."
        }

        // Color and status label
        var statusColor, statusLabel string
        if !status.Alive {
            statusColor = colorRed
            statusLabel = "● UNREACHABLE"
        } else if len(openPorts) > 0 {
            statusColor = colorGreen
            statusLabel = "● OPEN"
        } else {
            statusColor = colorYellow
            statusLabel = "● ALIVE (no open ports)"
        }

        row := fmt.Sprintf("%-18s %-8s %-30s %-30s %s",
            ip.String(), pingStr, hostname, portsDisplay, statusLabel)
        fmt.Printf("%s%s%s\n", statusColor, row, colorReset)
    }

    fmt.Println(strings.Repeat("═", 90))
}

// ExportResults writes to CSV, JSON, TXT, and/or HTML if filenames provided.
func ExportResults(csvFile, jsonFile, txtFile, htmlFile string, rs *ResultStore) error {
    if csvFile != "" {
        lower := strings.ToLower(csvFile)
        if strings.HasSuffix(lower, ".txt") && txtFile == "" {
            txtFile = csvFile
            csvFile = ""
        } else if strings.HasSuffix(lower, ".json") && jsonFile == "" {
            jsonFile = csvFile
            csvFile = ""
        } else if (strings.HasSuffix(lower, ".html") || strings.HasSuffix(lower, ".htm")) && htmlFile == "" {
            htmlFile = csvFile
            csvFile = ""
        }
    }

    if csvFile != "" {
        if err := writeCSV(csvFile, rs); err != nil {
            return err
        }
    }
    if jsonFile != "" {
        if err := writeJSON(jsonFile, rs); err != nil {
            return err
        }
    }
    if txtFile != "" {
        if err := writeTXT(txtFile, rs); err != nil {
            return err
        }
    }
    if htmlFile != "" {
        if err := writeHTML(htmlFile, rs); err != nil {
            return err
        }
    }
    return nil
}

func writeCSV(filename string, rs *ResultStore) error {
    f, err := os.Create(filename)
    if err != nil {
        return err
    }
    defer f.Close()
    w := csv.NewWriter(f)
    w.Write([]string{"IP", "Port", "Service", "Banner"})
    for _, entry := range rs.AllResults() {
        w.Write([]string{entry.IP.String(), strconv.Itoa(entry.Port), entry.Service, entry.Banner})
    }
    w.Flush()
    return w.Error()
}

func writeJSON(filename string, rs *ResultStore) error {
    f, err := os.Create(filename)
    if err != nil {
        return err
    }
    defer f.Close()
    enc := json.NewEncoder(f)
    enc.SetIndent("", "  ")
    // Convert to map for easier serialization
    out := make(map[string]map[int]ResultEntry)
    rs.mu.RLock()
    defer rs.mu.RUnlock()
    for ip, ports := range rs.entries {
        out[ip.String()] = ports
    }
    return enc.Encode(out)
}

func writeTXT(filename string, rs *ResultStore) error {
    f, err := os.Create(filename)
    if err != nil {
        return err
    }
    defer f.Close()

    results := rs.AllResults()
    if len(results) == 0 {
        _, err := fmt.Fprintln(f, "No open ports found.")
        return err
    }

    fmt.Fprintf(f, "Open Ports Report (%d open ports found across %d live hosts)\n", len(results), rs.LiveHosts())
    fmt.Fprintln(f, "================================================================================")
    w := tabwriter.NewWriter(f, 0, 0, 3, ' ', 0)
    fmt.Fprintln(w, "IP ADDRESS\tPORT\tSERVICE\tBANNER")
    fmt.Fprintln(w, "----------\t----\t-------\t------")
    for _, r := range results {
        banner := r.Banner
        banner = strings.ReplaceAll(banner, "\r", "")
        banner = strings.ReplaceAll(banner, "\n", " ")
        banner = strings.TrimSpace(banner)
        fmt.Fprintf(w, "%s\t%d\t%s\t%s\n", r.IP, r.Port, r.Service, banner)
    }
    w.Flush()
    fmt.Fprintln(f, "================================================================================")
    return nil
}

func writeHTML(filename string, rs *ResultStore) error {
    f, err := os.Create(filename)
    if err != nil {
        return err
    }
    defer f.Close()

    results := rs.AllResults()
    fmt.Fprintln(f, `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Network Scan Results</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #121212; color: #e0e0e0; padding: 20px; }
        h1 { color: #4fc3f7; }
        .summary { background-color: #1e1e1e; padding: 15px; border-radius: 8px; margin-bottom: 20px; border-left: 4px solid #4fc3f7; }
        table { width: 100%; border-collapse: collapse; background-color: #1e1e1e; border-radius: 8px; overflow: hidden; }
        th, td { padding: 12px 15px; text-align: left; border-bottom: 1px solid #2c2c2c; }
        th { background-color: #2b2b2b; color: #81d4fa; text-transform: uppercase; font-size: 13px; letter-spacing: 0.5px; }
        tr:hover { background-color: #2a2a2a; }
        .badge { background-color: #0288d1; color: white; padding: 4px 8px; border-radius: 4px; font-size: 12px; font-weight: bold; }
    </style>
</head>
<body>
    <h1>Network Port Scan Results</h1>
    <div class="summary">
        <p><strong>Live Hosts:</strong> `+strconv.Itoa(rs.LiveHosts())+` | <strong>Open Ports Discovered:</strong> `+strconv.Itoa(len(results))+`</p>
    </div>
    <table>
        <thead>
            <tr>
                <th>IP Address</th>
                <th>Port</th>
                <th>Service</th>
                <th>Banner</th>
            </tr>
        </thead>
        <tbody>`)

    for _, r := range results {
        banner := strings.TrimSpace(r.Banner)
        service := r.Service
        fmt.Fprintf(f, `            <tr>
                <td><strong>%s</strong></td>
                <td><span class="badge">%d</span></td>
                <td>%s</td>
                <td><code>%s</code></td>
            </tr>
`, r.IP.String(), r.Port, service, banner)
    }

    fmt.Fprintln(f, `        </tbody>
    </table>
</body>
</html>`)
    return nil
}

