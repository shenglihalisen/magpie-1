package frptunnel

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// ProxyInfo is one [[proxies]] (TOML) or one INI section.
type ProxyInfo struct {
	Name       string `json:"name"`
	Type       string `json:"type"`
	LocalIP    string `json:"localIP"`
	LocalPort  int    `json:"localPort"`
	RemotePort int    `json:"remotePort,omitempty"`
}

// ParsedConfig is what the plugin reads from an imported frpc config.
type ParsedConfig struct {
	ServerAddr string      `json:"serverAddr"`
	ServerPort int         `json:"serverPort"`
	Proxies    []ProxyInfo `json:"proxies"`
}

type tomlProxy struct {
	Name       string `toml:"name"`
	Type       string `toml:"type"`
	LocalIP    string `toml:"localIP"`
	LocalPort  int    `toml:"localPort"`
	RemotePort int    `toml:"remotePort"`
}

type tomlConfig struct {
	ServerAddr string      `toml:"serverAddr"`
	ServerPort int         `toml:"serverPort"`
	Proxies    []tomlProxy `toml:"proxies"`
}

// ParseConfig reads the fields the plugin needs from a frpc config: server
// address and each proxy's local port. It accepts the TOML form ([[proxies]])
// and the legacy INI form ([common] + sections).
func ParseConfig(text string) (ParsedConfig, error) {
	t := strings.TrimSpace(text)
	if t == "" {
		return ParsedConfig{}, fmt.Errorf("empty config")
	}
	var out ParsedConfig
	if strings.Contains(t, "[[proxies]]") || strings.Contains(t, "[proxies.") || strings.Contains(t, "serverAddr") {
		var c tomlConfig
		if err := toml.Unmarshal([]byte(t), &c); err != nil {
			return ParsedConfig{}, fmt.Errorf("parse TOML: %w", err)
		}
		out.ServerAddr, out.ServerPort = c.ServerAddr, c.ServerPort
		for _, p := range c.Proxies {
			out.Proxies = append(out.Proxies, ProxyInfo{Name: p.Name, Type: p.Type,
				LocalIP: p.LocalIP, LocalPort: p.LocalPort, RemotePort: p.RemotePort})
		}
	} else {
		out = parseINI(t)
	}
	for i := range out.Proxies {
		if out.Proxies[i].LocalIP == "" {
			out.Proxies[i].LocalIP = "127.0.0.1"
		}
	}
	if len(out.Proxies) == 0 {
		return out, fmt.Errorf("no [[proxies]] in config")
	}
	for _, p := range out.Proxies {
		switch p.Type {
		case "", "tcp", "http", "https":
		default:
			return out, fmt.Errorf("proxy %s: type %s is not supported (the tunnel API is HTTP over TCP only)", p.Name, p.Type)
		}
	}
	return out, nil
}

// parseINI reads the legacy frpc INI: [common] is the server, every other
// section is a proxy (its name is the section name).
func parseINI(s string) ParsedConfig {
	var c ParsedConfig
	section := ""
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			if section != "common" && !strings.HasPrefix(section, "range") {
				c.Proxies = append(c.Proxies, ProxyInfo{Name: section, LocalIP: "127.0.0.1"})
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(strings.ToLower(k)), strings.TrimSpace(v)
		if section == "common" {
			switch k {
			case "server_addr":
				c.ServerAddr = v
			case "server_port":
				c.ServerPort, _ = strconv.Atoi(v)
			}
			continue
		}
		if section == "" || section == "common" {
			continue
		}
		p := &c.Proxies[len(c.Proxies)-1]
		switch k {
		case "type":
			p.Type = v
		case "local_ip":
			p.LocalIP = v
		case "local_port":
			p.LocalPort, _ = strconv.Atoi(v)
		case "remote_port":
			p.RemotePort, _ = strconv.Atoi(v)
		}
	}
	return c
}

// ConfigPorts returns the distinct local ports the plugin must listen on,
// sorted. These come from the imported config (not from a setting): if the
// config says 34567, the plugin listens on 127.0.0.1:34567.
func ConfigPorts(c ParsedConfig) []int {
	set := map[int]bool{}
	for _, p := range c.Proxies {
		if p.LocalPort > 0 {
			set[p.LocalPort] = true
		}
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// CheckListenPort reports whether the plugin can bind 127.0.0.1:port, and if
// not why. It opens and closes the listener.
func CheckListenPort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid localPort %d", port)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		if port == 3425 {
			return fmt.Errorf("127.0.0.1:3425 is taken by magpie's main gateway: change localPort in the config to a free port (e.g. 3427) and import again")
		}
		return fmt.Errorf("127.0.0.1:%d is taken: change localPort in the config to a free port: %v", port, err)
	}
	ln.Close()
	return nil
}

// RedactToken replaces likely secret values in a line for display.
func RedactToken(s string) string {
	lower := strings.ToLower(s)
	for _, k := range []string{"token", "secret", "password"} {
		if i := strings.Index(lower, k); i >= 0 {
			if j := strings.IndexAny(s[i:], "=:"); j >= 0 {
				return s[:i+j+1] + " ***"
			}
		}
	}
	return s
}

// WithTunnelProxy returns the derived frpc config text with transport.proxyURL
// set to proxy (only the derived copy; the imported config is never changed).
// An empty proxy returns text unchanged.
func WithTunnelProxy(text, proxy string) (string, error) {
	proxy = strings.TrimSpace(proxy)
	if proxy == "" {
		return text, nil
	}
	u, err := url.Parse(proxy)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5") || u.Host == "" {
		return "", fmt.Errorf("invalid tunnelProxy %q: want an http(s)://host:port proxy URL", proxy)
	}
	if !strings.Contains(text, "[[proxies]]") {
		return text, nil // only TOML form has transport.proxyURL
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "transport.proxyURL") || strings.HasPrefix(strings.TrimSpace(line), "proxyURL") {
			return text, nil // the config already names one; leave it alone
		}
	}
	return "transport.proxyURL = " + strconv.Quote(proxy) + "\n" + text, nil
}

// WithServerAddr returns a derived TOML config with serverAddr/serverPort
// replaced, for the optional backup-frps failover. The imported config is
// never modified; apply validates and stores the derived copy as a new id.
func WithServerAddr(text, host string, port int) (string, error) {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if host == "" || port <= 0 || port > 65535 {
		return "", fmt.Errorf("invalid server %q:%d", host, port)
	}
	if !strings.Contains(text, "[[proxies]]") {
		return "", fmt.Errorf("failover supports TOML frpc config only")
	}
	lines := strings.Split(text, "\n")
	haveAddr, havePort := false, false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "[") {
			continue
		}
		indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
		key := strings.TrimSpace(strings.SplitN(trimmed, "=", 2)[0])
		switch key {
		case "serverAddr":
			lines[i] = indent + "serverAddr = " + strconv.Quote(host)
			haveAddr = true
		case "serverPort":
			lines[i] = indent + "serverPort = " + strconv.Itoa(port)
			havePort = true
		}
	}
	if !haveAddr {
		lines = append([]string{"serverAddr = " + strconv.Quote(host)}, lines...)
	}
	if !havePort {
		lines = append([]string{"serverPort = " + strconv.Itoa(port)}, lines...)
	}
	out := strings.Join(lines, "\n")
	c, err := ParseConfig(out)
	if err != nil {
		return "", err
	}
	if c.ServerAddr != host || c.ServerPort != port {
		return "", fmt.Errorf("server override did not take effect")
	}
	return out, nil
}

// WithProxyProtocol returns a derived TOML config with PROXY protocol v2
// enabled on every [[proxies]] entry that has no proxyProtocolVersion yet.
// The listener parses the header so the gate sees the real client IP; the
// imported config file itself is never changed.
func WithProxyProtocol(text string) (string, error) {
	if !strings.Contains(text, "[[proxies]]") {
		return text, nil
	}
	lines := strings.Split(text, "\n")
	var out []string
	changed := false
	for i := 0; i < len(lines); {
		if strings.TrimSpace(lines[i]) != "[[proxies]]" {
			out = append(out, lines[i])
			i++
			continue
		}
		j := i + 1
		for j < len(lines) {
			t := strings.TrimSpace(lines[j])
			if t == "[[proxies]]" {
				break
			}
			if strings.HasPrefix(t, "[") && !strings.HasPrefix(t, "[proxies.") {
				break
			}
			j++
		}
		block := append([]string(nil), lines[i:j]...)
		hasPP, hasTransport := false, false
		for _, l := range block {
			t := strings.TrimSpace(l)
			if strings.HasPrefix(t, "proxyProtocolVersion") {
				hasPP = true
			}
			if t == "[proxies.transport]" {
				hasTransport = true
			}
		}
		if !hasPP {
			if hasTransport {
				at := -1
				for k, l := range block {
					if strings.TrimSpace(l) == "[proxies.transport]" {
						at = k
						break
					}
				}
				if at >= 0 {
					nb := make([]string, 0, len(block)+1)
					nb = append(nb, block[:at+1]...)
					nb = append(nb, `proxyProtocolVersion = "v2"`)
					nb = append(nb, block[at+1:]...)
					block = nb
				}
			} else {
				block = append(block, "", "[proxies.transport]", `proxyProtocolVersion = "v2"`)
			}
			changed = true
		}
		out = append(out, block...)
		i = j
	}
	if !changed {
		return text, nil
	}
	res := strings.Join(out, "\n")
	if _, err := ParseConfig(res); err != nil {
		return "", err
	}
	return res, nil
}
