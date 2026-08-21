package scan

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestExportResults(t *testing.T) {
	tmpDir := t.TempDir()
	csvPath := filepath.Join(tmpDir, "results.csv")
	jsonPath := filepath.Join(tmpDir, "results.json")
	txtPath := filepath.Join(tmpDir, "results.txt")
	htmlPath := filepath.Join(tmpDir, "results.html")

	store := NewResultStore()
	addr := netip.MustParseAddr("192.168.1.10")
	store.AddResult(addr, 80, "HTTP", "Server: nginx")
	store.AddResult(addr, 443, "HTTPS", "")

	if store.LiveHosts() != 1 {
		t.Fatalf("expected 1 live host, got %d", store.LiveHosts())
	}
	if store.OpenPorts() != 2 {
		t.Fatalf("expected 2 open ports, got %d", store.OpenPorts())
	}

	err := ExportResults(csvPath, jsonPath, txtPath, htmlPath, store)
	if err != nil {
		t.Fatalf("ExportResults failed: %v", err)
	}

	// Verify CSV file exists and has size > 0
	csvData, err := os.ReadFile(csvPath)
	if err != nil || len(csvData) == 0 {
		t.Fatalf("invalid CSV export: err=%v, len=%d", err, len(csvData))
	}

	// Verify JSON file format
	jsonData, err := os.ReadFile(jsonPath)
	if err != nil || len(jsonData) == 0 {
		t.Fatalf("invalid JSON export: err=%v, len=%d", err, len(jsonData))
	}

	// Verify TXT file format
	txtData, err := os.ReadFile(txtPath)
	if err != nil || len(txtData) == 0 {
		t.Fatalf("invalid TXT export: err=%v, len=%d", err, len(txtData))
	}

	// Verify HTML file format
	htmlData, err := os.ReadFile(htmlPath)
	if err != nil || len(htmlData) == 0 {
		t.Fatalf("invalid HTML export: err=%v, len=%d", err, len(htmlData))
	}

	var parsed map[string]map[int]ResultEntry
	if err := json.Unmarshal(jsonData, &parsed); err != nil {
		t.Fatalf("JSON unmarshal error: %v", err)
	}

	if entries, ok := parsed["192.168.1.10"]; !ok || len(entries) != 2 {
		t.Errorf("unexpected JSON output structure: %+v", parsed)
	}
}

func TestAllResultsSorting(t *testing.T) {
	store := NewResultStore()
	addr1 := netip.MustParseAddr("192.168.1.10")
	addr2 := netip.MustParseAddr("192.168.1.2")

	store.AddResult(addr1, 443, "HTTPS", "")
	store.AddResult(addr1, 80, "HTTP", "")
	store.AddResult(addr2, 22, "SSH", "")

	results := store.AllResults()
	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}

	// Should be sorted by IP (192.168.1.2 first), then Port (80 before 443)
	if results[0].IP != addr2 || results[0].Port != 22 {
		t.Errorf("first result incorrect: %+v", results[0])
	}
	if results[1].IP != addr1 || results[1].Port != 80 {
		t.Errorf("second result incorrect: %+v", results[1])
	}
	if results[2].IP != addr1 || results[2].Port != 443 {
		t.Errorf("third result incorrect: %+v", results[2])
	}

	// Ensure PrintResults executes without panic
	store.PrintResults()
}

