package frptunnel

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func TestWithProxyProtocolAddsTransportField(t *testing.T) {
	out, err := WithProxyProtocol(sampleTOML)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `proxyProtocolVersion = "v2"`) {
		t.Fatalf("proxy protocol field missing:\n%s", out)
	}
	if strings.Contains(sampleTOML, "proxyProtocolVersion") {
		t.Fatal("source config was changed")
	}
	c, err := ParseConfig(out)
	if err != nil || len(c.Proxies) != 2 {
		t.Fatalf("derived config invalid: %v %+v", err, c)
	}
}

func proxyV2Header(src, dst string, sport, dport int) []byte {
	b := append([]byte{}, proxyV2Sig...)
	b = append(b, 0x21, 0x11, 0, 12) // v2 PROXY, TCP over IPv4, 12 address bytes
	ip := net.ParseIP(src).To4()
	ip2 := net.ParseIP(dst).To4()
	b = append(b, ip...)
	b = append(b, ip2...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(sport))
	b = append(b, p[:]...)
	binary.BigEndian.PutUint16(p[:], uint16(dport))
	b = append(b, p[:]...)
	return b
}

func TestProxyProtocolListenerRestoresRemoteIP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pl := newProxyProtoListener(ln)
	type result struct {
		addr string
		head string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		c, err := pl.Accept()
		if err != nil {
			ch <- result{err: err}
			return
		}
		buf := make([]byte, 4)
		_, err = c.Read(buf)
		ch <- result{addr: c.RemoteAddr().String(), head: string(buf), err: err}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write(append(proxyV2Header("203.0.113.7", "127.0.0.1", 45678, 5678), []byte("PING")...))
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatal(r.err)
		}
		if r.addr != "203.0.113.7:45678" {
			t.Fatalf("remote addr = %q", r.addr)
		}
		if r.head != "PING" {
			t.Fatalf("payload after header = %q", r.head)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout")
	}
	c.Close()
	ln.Close()
}

func TestProxyProtocolListenerKeepsPlainHTTP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pl := newProxyProtoListener(ln)
	done := make(chan string, 1)
	go func() {
		c, err := pl.Accept()
		if err != nil {
			done <- "accept: " + err.Error()
			return
		}
		buf := make([]byte, 5)
		_, _ = c.Read(buf)
		done <- string(buf)
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	select {
	case got := <-done:
		if !bytes.HasPrefix([]byte(got), []byte("GET /")) {
			t.Fatalf("plain HTTP bytes lost: %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout")
	}
	c.Close()
	ln.Close()
}
