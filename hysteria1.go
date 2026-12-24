package main

// Hysteria v1, after Vair (vair/internal/link/hysteria1.go) — the first Hysteria
// protocol, QUIC with its own congestion control, still common in free lists
// and Clash subscriptions. sing-box runs it ("hysteria"); xray does not.
//
// The share link, as v1.hysteria.network/docs/uri-scheme/ defines it:
//
//	hysteria://host:port?protocol=udp&auth=…&peer=…&insecure=1&upmbps=100&downmbps=100&alpn=hysteria&obfs=xplus&obfsParam=…#name
//
// upmbps and downmbps are required by the scheme and by sing-box (the speeds
// are what the protocol sends at, not a limit); protocol is udp, wechat-video
// or faketcp, and sing-box has only udp. Also read, as other producers write
// them: the auth in the userinfo, sni= for peer=, mport= for a port-hopping
// range.

import (
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
)

type HysteriaParams struct {
	Raw      string
	Auth     string
	Host     string
	Port     int
	Name     string
	SNI      string
	ALPN     string // comma-separated; "hysteria" when empty
	Insecure bool
	UpMbps   int
	DownMbps int
	Obfs     string // the xplus obfuscation password (obfsParam)
	Protocol string // udp (the default) | wechat-video | faketcp
	Ports    string // port hopping: "20000-30000,443"
	Network  string // UI: always "quic"
	Security string // UI: always "tls"
}

// Speeds for a link that leaves them out. The scheme requires them and sing-box
// refuses to start without them; a link without them is still a server
// someone published, and these are low enough not to flood a slow line.
const (
	hysteriaDefaultUp   = 10
	hysteriaDefaultDown = 50
)

// hysteriaProtocolUnsupported is why a Hysteria v1 link over faketcp or
// wechat-video is refused.
const hysteriaProtocolUnsupported = "sing-box runs Hysteria v1 over UDP only, not faketcp or wechat-video"

func parseHysteria(raw string) (*HysteriaParams, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "hysteria://") {
		return nil, fmt.Errorf("not a hysteria URL")
	}
	base, name := splitFragment(raw)
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("url.Parse: %w", err)
	}
	p := &HysteriaParams{Raw: raw, Network: "quic", Security: "tls"}
	p.Host = u.Hostname()
	if p.Host == "" {
		return nil, fmt.Errorf("empty host")
	}
	if port := u.Port(); port == "" {
		p.Port = 443
	} else if p.Port, err = strconv.Atoi(port); err != nil {
		return nil, fmt.Errorf("bad port: %w", err)
	}
	p.Name = name
	if p.Name == "" {
		p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	q := parseQuery(u.RawQuery)
	get := func(k string) string { return strings.TrimSpace(q.Get(k)) }
	p.Auth = firstNonEmpty(q.Get("auth"), q.Get("auth_str"))
	if p.Auth == "" && u.User != nil {
		p.Auth = u.User.Username()
		if pw, has := u.User.Password(); has {
			p.Auth += ":" + pw
		}
	}
	p.SNI = firstNonEmpty(get("peer"), get("sni"))
	p.ALPN = get("alpn")
	p.Insecure = truthy(get("insecure"))
	p.UpMbps = hysteriaMbps(firstNonEmpty(get("upmbps"), get("up")), hysteriaDefaultUp)
	p.DownMbps = hysteriaMbps(firstNonEmpty(get("downmbps"), get("down")), hysteriaDefaultDown)
	p.Obfs = firstNonEmpty(q.Get("obfsParam"), q.Get("obfs-password"))
	p.Protocol = strings.ToLower(get("protocol"))
	if p.Protocol == "" {
		p.Protocol = "udp"
	}
	p.Ports = firstNonEmpty(get("mport"), get("ports"))
	return p, nil
}

// hysteriaMbps reads a speed ("100", "100 Mbps", "1 Gbps") as whole Mbps — a
// bare number is Mbps already — or def when there is none.
func hysteriaMbps(s string, def int) int {
	s = strings.ToLower(strings.TrimSpace(s))
	i := 0
	for i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] == '.') {
		i++
	}
	n, err := strconv.ParseFloat(s[:i], 64)
	if err != nil || n <= 0 {
		return def
	}
	switch unit := strings.TrimSpace(s[i:]); {
	case strings.HasPrefix(unit, "g"):
		n *= 1000
	case strings.HasPrefix(unit, "k"):
		n /= 1000
	case unit == "bps" || unit == "b":
		n /= 1e6
	}
	return int(math.Round(math.Min(math.Max(n, 1), 1e6)))
}

// singboxOutboundHysteria builds the sing-box "hysteria" outbound; nil for a
// link over anything but UDP.
func singboxOutboundHysteria(p *HysteriaParams) map[string]interface{} {
	if p == nil || p.Protocol != "udp" {
		return nil
	}
	alpn := splitALPN(p.ALPN)
	if len(alpn) == 0 {
		alpn = []string{"hysteria"} // v1's own default
	}
	// No uTLS: the handshake is QUIC's own, as for Hysteria2.
	tls := map[string]interface{}{"enabled": true, "alpn": alpn}
	if sni := firstNonEmpty(p.SNI, p.Host); sni != "" {
		tls["server_name"] = sni
	}
	if p.Insecure {
		tls["insecure"] = true
	}
	out := map[string]interface{}{
		"type": "hysteria", "tag": "proxy",
		"server": p.Host, "server_port": p.Port,
		"up_mbps": p.UpMbps, "down_mbps": p.DownMbps, "tls": tls,
	}
	if p.Auth != "" {
		out["auth_str"] = p.Auth
	}
	if p.Obfs != "" {
		out["obfs"] = p.Obfs
	}
	if ports := singboxServerPorts(p.Ports); len(ports) > 0 {
		out["server_ports"] = ports
	}
	return out
}

// singboxServerPorts turns a port-hopping list as links write it
// ("20000-30000,443") into sing-box's server_ports (["20000:30000",
// "443:443"] — sing-box takes ranges only). Nil for nothing usable; an entry
// that is not a port or a range of ports is left out.
func singboxServerPorts(spec string) []string {
	var out []string
	for _, r := range portRanges(spec) {
		out = append(out, fmt.Sprintf("%d:%d", r[0], r[1]))
	}
	return out
}

// portRanges reads a port-hopping list ("443,20000-30000"): single ports and
// ranges, those a port cannot have left out.
func portRanges(spec string) [][2]int {
	var out [][2]int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, ok := strings.Cut(strings.ReplaceAll(part, ":", "-"), "-")
		if !ok {
			hi = lo
		}
		a, errA := strconv.Atoi(strings.TrimSpace(lo))
		b, errB := strconv.Atoi(strings.TrimSpace(hi))
		if errA != nil || errB != nil || a < 1 || b > 65535 || a > b {
			continue
		}
		out = append(out, [2]int{a, b})
	}
	return out
}
