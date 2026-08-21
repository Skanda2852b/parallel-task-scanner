package scan

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

// ReadBannerFromConn reads up to 256 bytes from an active network connection.
func ReadBannerFromConn(conn net.Conn, timeout time.Duration) string {
	conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 256)
	n, err := io.ReadAtLeast(conn, buf, 1)
	if err != nil && n == 0 {
		return ""
	}
	return string(buf[:n])
}

// ProbeService performs protocol-specific probing to verify a service is actually running.
// Returns (serviceName, banner, verified). Verified=true means we got a valid protocol response.
func ProbeService(ctx context.Context, host netip.Addr, port int, timeout time.Duration) (string, string, bool) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host.String(), fmt.Sprint(port)))
	if err != nil {
		return "", "", false
	}
	defer conn.Close()

	// Set deadline for the entire probe
	deadline := time.Now().Add(timeout)
	conn.SetDeadline(deadline)

	switch port {
	case 80, 8080, 8081, 8888:
		return probeHTTP(conn, deadline)
	case 443, 8443:
		return probeHTTPS(ctx, host, port, conn, deadline)
	case 22:
		return probeSSH(conn, deadline)
	case 21:
		return probeFTP(conn, deadline)
	case 25, 587:
		return probeSMTP(conn, deadline)
	case 3306:
		return probeMySQL(conn, deadline)
	case 5432:
		return probePostgreSQL(conn, deadline)
	case 6379:
		return probeRedis(conn, deadline)
	case 3389:
		return probeRDP(conn, deadline)
	default:
		// Generic banner grab for unknown ports
		banner := ReadBannerFromConn(conn, timeout)
		return WellKnownService(port), banner, banner != ""
	}
}

func probeHTTP(conn net.Conn, deadline time.Time) (string, string, bool) {
	req := "GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: scanner\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return "HTTP", "", false
	}
	conn.SetReadDeadline(deadline)
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		return "HTTP", "", false
	}
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "HTTP/") {
		// Read a bit more for server header
		banner := line
		for i := 0; i < 5; i++ {
			h, err := reader.ReadString('\n')
			if err != nil {
				break
			}
			h = strings.TrimSpace(h)
			if h == "" {
				break
			}
			if strings.HasPrefix(strings.ToLower(h), "server:") {
				banner += " | " + h
				break
			}
		}
		return "HTTP", banner, true
	}
	return "HTTP", "", false
}

func probeHTTPS(ctx context.Context, host netip.Addr, port int, conn net.Conn, deadline time.Time) (string, string, bool) {
	// Upgrade to TLS
	tlsConn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         host.String(),
	})
	defer tlsConn.Close()

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return "HTTPS", "", false
	}

	req := "GET / HTTP/1.0\r\nHost: " + host.String() + "\r\nUser-Agent: scanner\r\n\r\n"
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		return "HTTPS", "", false
	}
	tlsConn.SetReadDeadline(deadline)
	reader := bufio.NewReader(tlsConn)
	line, err := reader.ReadString('\n')
	if err != nil {
		return "HTTPS", "", false
	}
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "HTTP/") {
		banner := line
		for i := 0; i < 5; i++ {
			h, err := reader.ReadString('\n')
			if err != nil {
				break
			}
			h = strings.TrimSpace(h)
			if h == "" {
				break
			}
			if strings.HasPrefix(strings.ToLower(h), "server:") {
				banner += " | " + h
				break
			}
		}
		return "HTTPS", banner, true
	}
	return "HTTPS", "", false
}

func probeSSH(conn net.Conn, deadline time.Time) (string, string, bool) {
	conn.SetReadDeadline(deadline)
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		return "SSH", "", false
	}
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "SSH-") {
		return "SSH", line, true
	}
	return "SSH", "", false
}

func probeFTP(conn net.Conn, deadline time.Time) (string, string, bool) {
	conn.SetReadDeadline(deadline)
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		return "FTP", "", false
	}
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "220") {
		return "FTP", line, true
	}
	return "FTP", "", false
}

func probeSMTP(conn net.Conn, deadline time.Time) (string, string, bool) {
	conn.SetReadDeadline(deadline)
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		return "SMTP", "", false
	}
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "220") {
		return "SMTP", line, true
	}
	return "SMTP", "", false
}

func probeMySQL(conn net.Conn, deadline time.Time) (string, string, bool) {
	conn.SetReadDeadline(deadline)
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil || n < 5 {
		return "MySQL", "", false
	}
	// MySQL greeting packet starts with protocol version (1 byte)
	if buf[0] >= 10 {
		return "MySQL", string(buf[:n]), true
	}
	return "MySQL", "", false
}

func probePostgreSQL(conn net.Conn, deadline time.Time) (string, string, bool) {
	// Send startup packet
	startup := []byte{0x00, 0x03, 0x00, 0x00, 0x75, 0x73, 0x65, 0x72, 0x00, 0x70, 0x6f, 0x73, 0x74, 0x67, 0x72, 0x65, 0x73, 0x00, 0x00}
	if _, err := conn.Write(startup); err != nil {
		return "PostgreSQL", "", false
	}
	conn.SetReadDeadline(deadline)
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return "PostgreSQL", "", false
	}
	// Check for authentication request or error
	if buf[0] == 'R' || buf[0] == 'E' || buf[0] == 'S' {
		return "PostgreSQL", string(buf[:n]), true
	}
	return "PostgreSQL", "", false
}

func probeRedis(conn net.Conn, deadline time.Time) (string, string, bool) {
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return "Redis", "", false
	}
	conn.SetReadDeadline(deadline)
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		return "Redis", "", false
	}
	line = strings.TrimSpace(line)
	if line == "+PONG" {
		return "Redis", line, true
	}
	return "Redis", "", false
}

func probeRDP(conn net.Conn, deadline time.Time) (string, string, bool) {
	// Send X.224 Connection Request
	req := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00}
	if _, err := conn.Write(req); err != nil {
		return "RDP", "", false
	}
	conn.SetReadDeadline(deadline)
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil || n < 4 {
		return "RDP", "", false
	}
	// Check for X.224 Connection Confirm (0x03) or MCS Connect Initial
	if buf[0] == 0x03 || (n >= 8 && buf[0] == 0x03 && buf[1] == 0x00) {
		return "RDP", fmt.Sprintf("RDP response (%d bytes)", n), true
	}
	return "RDP", "", false
}

// GrabBanner reads up to 256 bytes from an open port (legacy, uses passive grab).
func GrabBanner(ctx context.Context, host netip.Addr, port int, timeout time.Duration) string {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host.String(), fmt.Sprint(port)))
	if err != nil {
		return ""
	}
	defer conn.Close()
	return ReadBannerFromConn(conn, timeout)
}

// WellKnownService returns the service name for a well-known port.
func WellKnownService(port int) string {
	services := map[int]string{
		21:   "FTP",
		22:   "SSH",
		23:   "Telnet",
		25:   "SMTP",
		80:   "HTTP",
		110:  "POP3",
		143:  "IMAP",
		443:  "HTTPS",
		993:  "IMAPS",
		995:  "POP3S",
		3306: "MySQL",
		3389: "RDP",
		5432: "PostgreSQL",
		6379: "Redis",
		8080: "HTTP-Alt",
		8443: "HTTPS-Alt",
	}
	if name, ok := services[port]; ok {
		return name
	}
	return "unknown"
}
