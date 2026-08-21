package scan

import (
    "testing"
)

func TestParseTargets(t *testing.T) {
    tests := []struct {
        input string
        want  int
    }{
        {"192.168.1.1", 1},
        {"192.168.1.0/30", 2},
        {"192.168.1.0/32", 1},
        {"192.168.1.0/24", 254},
        {"192.168.1.1-10", 10},
        {"192.168.1.1-192.168.1.3", 3},
    }
    for _, tt := range tests {
        got, err := ParseTargets(tt.input)
        if err != nil {
            t.Errorf("ParseTargets(%q) error: %v", tt.input, err)
            continue
        }
        if len(got) != tt.want {
            t.Errorf("ParseTargets(%q) = %d, want %d", tt.input, len(got), tt.want)
        }
    }
}

func TestParsePorts(t *testing.T) {
    ports, err := ParsePorts("1-5,10,20-22")
    if err != nil {
        t.Fatal(err)
    }
    expected := []int{1, 2, 3, 4, 5, 10, 20, 21, 22}
    if len(ports) != len(expected) {
        t.Fatalf("got %d ports, want %d", len(ports), len(expected))
    }
    for i, p := range ports {
        if p != expected[i] {
            t.Errorf("port %d = %d, want %d", i, p, expected[i])
        }
    }
}
