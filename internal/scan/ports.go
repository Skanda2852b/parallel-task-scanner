package scan

import (
    "fmt"
    "strconv"
    "strings"
)

// ParsePorts expands a port specification like "1-1024,80,443" into a slice of ints.
func ParsePorts(spec string) ([]int, error) {
    if spec == "" {
        return nil, nil
    }
    parts := strings.Split(spec, ",")
    var ports []int
    for _, part := range parts {
        part = strings.TrimSpace(part)
        if part == "" {
            continue
        }
        if strings.Contains(part, "-") {
            // range
            bounds := strings.Split(part, "-")
            if len(bounds) != 2 {
                return nil, fmt.Errorf("invalid port range: %s", part)
            }
            start, err := strconv.Atoi(strings.TrimSpace(bounds[0]))
            if err != nil {
                return nil, err
            }
            end, err := strconv.Atoi(strings.TrimSpace(bounds[1]))
            if err != nil {
                return nil, err
            }
            if start < 1 || end > 65535 {
                return nil, fmt.Errorf("port out of range (1-65535): %s", part)
            }
            if start > end {
                return nil, fmt.Errorf("port range start > end: %s", part)
            }
            for p := start; p <= end; p++ {
                ports = append(ports, p)
            }
        } else {
            // single port
            p, err := strconv.Atoi(part)
            if err != nil {
                return nil, err
            }
            if p < 1 || p > 65535 {
                return nil, fmt.Errorf("port out of range (1-65535): %d", p)
            }
            ports = append(ports, p)
        }
    }
    return ports, nil
}
