package frptunnel

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// PROXY protocol v2 signature (HAProxy).
var proxyV2Sig = []byte{0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a}

// proxyProtoListener accepts both plain TCP (local health checks) and
// connections carrying a PROXY protocol v1/v2 header from frpc. When a
// header is present the original client's IP and port become the conn's
// RemoteAddr, so r.RemoteAddr at the gate is the real caller.
type proxyProtoListener struct{ net.Listener }

func newProxyProtoListener(l net.Listener) net.Listener { return &proxyProtoListener{Listener: l} }

func (l *proxyProtoListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	pc := &proxyConn{Conn: c, br: bufio.NewReader(c)}
	_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	head, _ := pc.br.Peek(12)
	if bytes.Equal(head, proxyV2Sig) {
		pc.readProxyV2()
	} else if len(head) >= 6 && string(head[:6]) == "PROXY " {
		pc.readProxyV1()
	}
	_ = c.SetReadDeadline(time.Time{})
	return pc, nil
}

type proxyConn struct {
	net.Conn
	br     *bufio.Reader
	remote net.Addr
}

func (c *proxyConn) Read(p []byte) (int, error) { return c.br.Read(p) }
func (c *proxyConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return c.Conn.RemoteAddr()
}

func (c *proxyConn) readProxyV2() {
	hdr := make([]byte, 16)
	if _, err := io.ReadFull(c.br, hdr); err != nil {
		return
	}
	// version 2, command PROXY (1); LOCAL (0) carries no address.
	if hdr[12]>>4 != 2 || hdr[12]&0x0f != 1 {
		n := int(binary.BigEndian.Uint16(hdr[14:16]))
		if n > 0 && n <= 65535 {
			_, _ = io.CopyN(io.Discard, c.br, int64(n))
		}
		return
	}
	n := int(binary.BigEndian.Uint16(hdr[14:16]))
	if n > 65535 {
		return
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(c.br, body); err != nil {
		return
	}
	switch hdr[13] >> 4 { // address family: 1 = IPv4, 2 = IPv6
	case 1:
		if len(body) >= 12 {
			ip := net.IPv4(body[0], body[1], body[2], body[3])
			port := int(binary.BigEndian.Uint16(body[8:10]))
			c.remote = &net.TCPAddr{IP: ip, Port: port}
		}
	case 2:
		if len(body) >= 36 {
			ip := make(net.IP, 16)
			copy(ip, body[0:16])
			port := int(binary.BigEndian.Uint16(body[32:34]))
			c.remote = &net.TCPAddr{IP: ip, Port: port}
		}
	}
}

func (c *proxyConn) readProxyV1() {
	line, err := c.br.ReadString('\n')
	if err != nil {
		return
	}
	parts := strings.Fields(line)
	// PROXY TCP4 <src> <dst> <sport> <dport>
	if len(parts) < 6 || (parts[1] != "TCP4" && parts[1] != "TCP6") {
		return
	}
	ip := net.ParseIP(parts[2])
	port, err := strconv.Atoi(parts[4])
	if ip == nil || err != nil || port <= 0 || port > 65535 {
		return
	}
	c.remote = &net.TCPAddr{IP: ip, Port: port}
}
