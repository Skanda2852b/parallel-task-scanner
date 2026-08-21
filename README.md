# Parallel Task Processor & IP Scanner

This project demonstrates Go concurrency with two complementary modules:

1. **Task Processor** – CPU-bound parallelism using a worker pool.
2. **IP Scanner** – I/O-bound concurrency for network scanning (inspired by Nmap/Angry IP Scanner).

## Features

### Task Processor
- Configurable number of tasks and workers.
- Three CPU-intensive task types: prime number generation, SHA-256 hashing, Fibonacci.
- Serial vs parallel benchmark with speedup measurement.

### IP Scanner
- CIDR, hyphenated range, single IP, or file input.
- Host discovery: ICMP ping + TCP connect fallback (port 80/443).
- Port scanning: TCP connect with configurable port list/range.
- Banner grabbing and service detection for well-known ports.
- Reverse DNS lookup with caching.
- Rate limiting to avoid flooding the network.
- Live progress table (updates every second).
- Export results to CSV and JSON.
- Graceful shutdown on Ctrl+C.

## Installation

```bash
go mod tidy
```

No additional system dependencies are required, but ICMP ping requires raw socket permissions (may need `sudo` on Linux/macOS). The scanner automatically falls back to TCP probes if ICMP fails.

## Usage

### 1. Building Executables (Optional)

You can build standalone binaries in the `bin/` directory:

```bash
# Build Task Processor
go build -o bin/task cmd/task/main.go

# Build IP Scanner
go build -o bin/scan cmd/scan/main.go
```

---

### 2. Task Processor (CPU-Bound Benchmark)

Measures serial vs. parallel processing execution speed and speedup across worker goroutines.

```bash
# Using go run
go run cmd/task/main.go -tasks 1000 -workers 8 -type prime

# Or using compiled binary
./bin/task -tasks 1000 -workers 8 -type prime
```

**Flags:**
- `-tasks`: Number of tasks to generate (default `1000`).
- `-workers`: Number of worker goroutines (default: host CPU cores).
- `-type`: Workload algorithm (`prime`, `hash`, or `fib`).

**Sample Output:**
```text
================================================================================
           SERIAL vs PARALLEL EXECUTION COMPARISON (-type prime)
================================================================================
METRIC              SERIAL EXECUTION      PARALLEL EXECUTION
------              ----------------      ------------------
Worker Goroutines   1 (Single-threaded)   8 Workers (Parallel)
Processed Tasks     1000 tasks            1000 tasks
Total Duration      53.88ms               15.99ms
Avg Time Per Task   53.88µs               15.99µs
Throughput          18557 tasks/sec       62513 tasks/sec
Time Saved          -                     37.89ms (70.3% faster)
Speedup Factor      1.00x                 3.37x
--------------------------------------------------------------------------------
RESULT: Parallel execution was 3.37x faster using 8 workers.

================================================================================
           TASK VOLUME SCALING COMPARISON (-type prime, 8 workers)
================================================================================
TASKS   SERIAL TIME    PARALLEL TIME   TIME SAVED      SPEEDUP
-----   -----------    -------------   ----------      -------
100     116.64µs       121.00µs        +4.36µs         0.96x
500     8.99ms         2.88ms          -6.10ms         3.11x
1000    54.45ms        14.04ms         -40.41ms        3.88x
2000    319.35ms       73.31ms         -246.04ms       4.36x
5000    3.12s          767.45ms        -2.35s          4.07x
--------------------------------------------------------------------------------
```

---

### 3. IP Scanner (I/O-Bound Network Scanner)

Scans target IP ranges or hostnames for live hosts, open TCP ports, and banner information, outputting a real-time progress ticker followed by a formatted summary table of open ports.

```bash
# Using go run (Export to Text file or HTML report)
go run cmd/scan/main.go -target 192.168.1.0/24 -ports 80,443,1-1000 -workers 200 -export results.txt -export-html report.html

# Or using compiled binary (Export to CSV, JSON, TXT, or HTML)
./bin/scan -target 127.0.0.1 -ports 22,80,443,6379,8080 -export-txt open_ports.txt -export-html report.html -export-json results.json
```

**Flags:**
- `-target`: Target CIDR (e.g. `192.168.1.0/24`), range (`192.168.1.1-254`), single IP (`127.0.0.1`), or `.txt` file with one target per line.
- `-ports`: Port list or range (e.g. `80,443`, `1-1000`, `22,80,8080`).
- `-workers`: Number of concurrent workers (default `200`).
- `-timeout`: Per-probe network timeout (default `500ms`).
- `-rate`: Maximum probes per second (`0` = unlimited).
- `-export`: Path to save exported file (detects `.txt`, `.html`, `.json`, or `.csv` extension automatically).
- `-export-txt`: Path to save plain text report file (`.txt`).
- `-export-html`: Path to save interactive dark-theme HTML report (`.html`).
- `-export-json`: Path to save structured JSON output file.

**Sample Output:**
```text
Live hosts: 1/1  |  Open ports: 2  |  Elapsed: 15.2ms

Scan completed. Found 1 live hosts, 2 open ports.

Open Ports (2 total):
IP ADDRESS   PORT   SERVICE   BANNER
----------   ----   -------   ------
127.0.0.1    22     SSH       SSH-2.0-OpenSSH_9.2p1
127.0.0.1    80     HTTP      Server: nginx
```

## Architecture

Both modules use the **worker pool** pattern:
- A generator feeds work into a buffered channel.
- A fixed number of goroutines pull work, process it, and send results to a collector.
- `sync.WaitGroup` ensures all workers finish.

**GMP Scheduler**: Go's scheduler maps goroutines to OS threads, enabling true parallelism when `GOMAXPROCS` > 1. The task processor shows linear speedup up to the number of CPU cores; the scanner's throughput plateaus due to network and file-descriptor limits (I/O-bound).

## Testing

```bash
go test -race ./...
```

Run benchmarks for the task processor:

```bash
go test -bench=. ./internal/task
```

## Responsible Use

This scanner is intended **only** for scanning networks you own or have explicit written authorization to test. Unauthorised scanning may be illegal and can trigger intrusion detection systems. Use responsibly and at your own risk.

## License

MIT
