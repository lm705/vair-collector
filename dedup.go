package main

// Canonical de-duplication, after Vair (vair/core/dedup.go).
//
// Two feeds often export the SAME server with the parameters written
// differently: reordered query strings, transport aliases (xray accepts
// type=raw and type=tcp for one transport), omitted-vs-explicit defaults,
// upper/lower-case hosts and UUIDs, vmess links whose base64 JSON has its keys
// in another order. Textually different, functionally identical.
//
// The key is built from the PARSED node: the parsers already fill protocol
// defaults, so field-by-field extraction is order- and encoding-independent,
// and known aliases are folded below.
//
// Design rule — asymmetric risk: merging two configs that are NOT the same
// hides one that might work (bad), while failing to merge two that are leaves a
// duplicate (harmless). So only certain equivalences are normalised, and every
// field that changes how the connection is made (flow, fp, pbk, sid, alpn,
// allowInsecure, the pin, VLESS Encryption, the xhttp extra…) stays in the key.
// Anything that fails to parse falls back to the exact body before "#name".

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

func normHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return h
}

// normPath folds "" and "/" — the same default path — on the HTTP-family
// transports; others keep the value verbatim (a gRPC service name is a name).
func normPath(network, p string) string {
	p = strings.TrimSpace(p)
	switch network {
	case "ws", "h2", "xhttp", "httpupgrade":
		if p == "" {
			return "/"
		}
	}
	return p
}

// normALPN lower-cases, trims and SORTS an ALPN list, so the same protocol set
// written in another order is one key.
func normALPN(s string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(s)), ",")
	out := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// normPin writes a certificate pin one way: "AB:CD:…" and "abcd…" are one
// certificate.
func normPin(pin string) string {
	return strings.ToLower(strings.NewReplacer(":", "", "-", "", " ", "").Replace(pin))
}

// speedKey is Hysteria2's bandwidth, when a link gives it: another speed is
// another way to send.
func speedKey(up, down int) string {
	if up == 0 && down == 0 {
		return ""
	}
	return fmt.Sprintf("\x00mbps=%d/%d", up, down)
}

// hopKey is a port-hopping list as part of the identity, when there is one.
func hopKey(ports string) string {
	if ports = strings.ReplaceAll(ports, " ", ""); ports == "" {
		return ""
	}
	return "\x00hop=" + ports
}

func boolKey(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// streamKey is the identity of a link's transport + TLS settings. The fields
// most links don't carry are appended only when set, so they cost nothing for
// the common case.
func streamKey(sp *StreamParams) []string {
	lc := func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
	net_ := sp.Network
	hdr := lc(sp.HeaderType)
	if hdr == "" {
		hdr = "none"
	}
	k := []string{
		net_, lc(sp.Security),
		normPath(net_, sp.Path), lc(sp.Host2), strings.TrimSpace(sp.ServiceName),
		lc(sp.SNI), normALPN(sp.ALPN), lc(sp.Fingerprint), boolKey(sp.AllowInsecure),
	}
	if sp.Security == "reality" {
		k = append(k, strings.TrimSpace(sp.PublicKey), lc(sp.ShortID), strings.TrimSpace(sp.SpiderX), strings.TrimSpace(sp.Mldsa65Verify))
	}
	opt := func(name, v string) {
		if v != "" {
			k = append(k, name+"="+v)
		}
	}
	switch net_ {
	case "tcp", "kcp":
		if hdr != "none" {
			opt("hdr", hdr)
		}
	}
	switch net_ {
	case "grpc":
		if strings.EqualFold(sp.Mode, "multi") {
			opt("mode", "multi")
		}
		opt("auth", lc(sp.Authority))
	case "xhttp":
		if m := lc(sp.Mode); m != "auto" {
			opt("mode", m)
		}
		opt("extra", strings.TrimSpace(sp.Extra))
	case "kcp":
		opt("seed", sp.Seed)
	}
	opt("fm", strings.TrimSpace(sp.FinalMask))
	opt("pcs", normPin(sp.PinnedCertSHA256))
	opt("vcn", lc(sp.VerifyCertName))
	opt("ech", strings.TrimSpace(sp.ECH))
	return k
}

// canonicalKey returns a stable identity for a node URL: two URLs that connect
// to the same server in the same way collapse to one key, regardless of
// query-parameter order, cosmetic params or the #name. Unparseable configs fall
// back to the raw text before the fragment, so nothing is merged by accident.
func canonicalKey(raw string) string {
	raw = strings.TrimSpace(raw)
	n, err := parseNode(raw)
	if err != nil || n == nil {
		return "?\x00" + nodeBody(raw)
	}
	return canonicalKeyNode(n)
}

// canonicalKeyNode is canonicalKey for an already-parsed node (avoids a second
// parse on the fetch hot path).
func canonicalKeyNode(n *Node) string {
	if n == nil {
		return ""
	}
	// The separator can't appear in the values, so distinct field layouts can
	// never collide.
	f := func(parts ...string) string { return strings.Join(parts, "\x00") }
	host := normHost(n.Host)
	port := fmt.Sprint(n.Port)
	lc := func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

	switch {
	case n.Vless != nil:
		p := n.Vless
		enc := ""
		if p.hasVlessEncryption() {
			enc = "enc=" + strings.TrimSpace(p.Encryption)
		}
		return f(append([]string{"vless", host, port, lc(p.UUID), strings.TrimSpace(p.Flow), enc}, streamKey(&p.StreamParams)...)...)

	case n.Trojan != nil:
		p := n.Trojan
		// The password is case-sensitive.
		return f(append([]string{"trojan", host, port, p.Password}, streamKey(&p.StreamParams)...)...)

	case n.Vmess != nil:
		p := n.Vmess
		scy := lc(p.Scy)
		if scy == "" {
			scy = "auto" // what the field means when it is absent
		}
		return f(append([]string{"vmess", host, port, lc(p.UUID), fmt.Sprint(p.AlterID), scy}, streamKey(&p.StreamParams)...)...)

	case n.SS != nil:
		p := n.SS
		// The method name is case-insensitive; the password is not. The plugin
		// is part of how the connection is made, so it stays in the key.
		return f("ss", host, port, lc(p.Method), p.Password,
			strings.TrimSpace(p.PluginName), strings.TrimSpace(p.PluginOpts))

	case n.Hysteria2 != nil:
		p := n.Hysteria2
		return f("hysteria2", host, port, p.Password,
			lc(p.SNI), normALPN(p.ALPN), lc(p.ObfsType), p.ObfsPassword,
			p.PinSHA256, boolKey(p.Insecure), p.ECH) + hopKey(p.Ports) + speedKey(p.UpMbps, p.DownMbps)

	case n.Hysteria != nil:
		p := n.Hysteria
		return f("hysteria", host, port, p.Auth, lc(p.SNI), normALPN(p.ALPN), p.Obfs,
			lc(p.Protocol), fmt.Sprint(p.UpMbps), fmt.Sprint(p.DownMbps), boolKey(p.Insecure)) + hopKey(p.Ports)

	case n.AnyTLS != nil:
		p := n.AnyTLS
		return f("anytls", host, port, p.Password, // the password is case-sensitive
			lc(p.SNI), normALPN(p.ALPN), lc(p.Fingerprint), boolKey(p.Insecure))

	case n.TUIC != nil:
		p := n.TUIC
		return f("tuic", host, port, lc(p.UUID), p.Password,
			lc(p.SNI), normALPN(p.ALPN), lc(p.CongestionControl), lc(p.UDPRelayMode), boolKey(p.Insecure))
	}
	return "?\x00" + nodeBody(n.Raw)
}
