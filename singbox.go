package main

// singbox.go — probe configs for sing-box (written for 1.14; see
// download-engines.ps1). sing-box owns the QUIC family (Hysteria, Hysteria2,
// TUIC), AnyTLS and the Shadowsocks plugins it ships. Since xray 26 it also carries what xray now
// refuses but sing-box still runs — a config that turns the certificate check
// off, VLESS/Trojan without TLS to a public address, the HTTP/2 and QUIC
// transports, the Shadowsocks ciphers xray dropped — so the TCP family has
// sing-box outbounds here too. engine.go decides which engine a node gets.
//
// The test config needs no "dns" block: with none, sing-box resolves the
// server's name through the system, which is what the probe wants.

import (
	"net/url"
	"strconv"
	"strings"
)

// singboxFingerprints are the uTLS fingerprints sing-box accepts. A link's fp=
// outside this set (an xray-only "HelloChrome_120", "unsafe", …) falls back to
// chrome rather than stopping sing-box.
var singboxFingerprints = map[string]bool{
	"chrome": true, "firefox": true, "edge": true, "safari": true, "360": true,
	"qq": true, "ios": true, "android": true, "random": true, "randomized": true,
}

func singboxOutboundHysteria2(p *Hysteria2Params) map[string]interface{} {
	if p == nil || p.PinSHA256 != "" { // the pin is what the link trusts: xray checks it
		return nil
	}
	alpn := splitALPN(p.ALPN)
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	tls := map[string]interface{}{"enabled": true, "insecure": p.Insecure, "alpn": alpn}
	if sni := firstNonEmpty(p.SNI, p.Host); sni != "" {
		tls["server_name"] = sni
	}
	if p.ECH != "" {
		tls["ech"] = map[string]interface{}{"enabled": true,
			"config": []string{"-----BEGIN ECH CONFIGS-----", p.ECH, "-----END ECH CONFIGS-----"}}
	}
	out := map[string]interface{}{
		"type": "hysteria2", "tag": "proxy",
		"server": p.Host, "server_port": p.Port, "password": p.Password, "tls": tls,
	}
	// An obfs object with an empty "type" is rejected, so only when present.
	if p.ObfsType != "" {
		out["obfs"] = map[string]interface{}{"type": p.ObfsType, "password": p.ObfsPassword}
	}
	if ports := singboxServerPorts(p.Ports); len(ports) > 0 {
		out["server_ports"] = ports
	}
	// With a speed given Hysteria2 sends at that rate (Brutal); without, it
	// finds the rate itself (BBR).
	if p.UpMbps > 0 {
		out["up_mbps"] = p.UpMbps
	}
	if p.DownMbps > 0 {
		out["down_mbps"] = p.DownMbps
	}
	return out
}

func singboxOutboundTUIC(p *TuicParams) map[string]interface{} {
	if p == nil {
		return nil
	}
	// sing-box REQUIRES a non-empty alpn for TUIC.
	alpn := splitALPN(p.ALPN)
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	tls := map[string]interface{}{"enabled": true, "insecure": p.Insecure, "alpn": alpn}
	if sni := firstNonEmpty(p.SNI, p.Host); sni != "" {
		tls["server_name"] = sni
	}
	out := map[string]interface{}{
		"type": "tuic", "tag": "proxy",
		"server": p.Host, "server_port": p.Port, "uuid": p.UUID, "password": p.Password, "tls": tls,
	}
	if p.CongestionControl != "" {
		out["congestion_control"] = p.CongestionControl
	}
	if p.UDPRelayMode != "" {
		out["udp_relay_mode"] = p.UDPRelayMode
	}
	return out
}

func ssPluginSupportedBySingbox(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "v2ray-plugin", "obfs-local", "simple-obfs", "shadow-tls":
		return true
	}
	return false
}

func singboxPluginName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "simple-obfs" {
		return "obfs-local"
	}
	return n
}

// singboxSSMethod returns the sing-box spelling of a Shadowsocks cipher, or ""
// when sing-box doesn't implement it.
func singboxSSMethod(m string) string {
	m = strings.ToLower(strings.TrimSpace(m))
	switch m {
	case "chacha20-poly1305", "aead_chacha20_poly1305":
		return "chacha20-ietf-poly1305"
	case "xchacha20-poly1305", "aead_xchacha20_poly1305":
		return "xchacha20-ietf-poly1305"
	case "aead_aes_128_gcm":
		return "aes-128-gcm"
	case "aead_aes_256_gcm":
		return "aes-256-gcm"
	case "plain":
		return "none"
	case "none", "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
		"chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
		"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
		"aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
		"aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
		"rc4-md5", "chacha20-ietf", "xchacha20":
		return m
	}
	return ""
}

func singboxOutboundShadowsocks(p *SSParams) map[string]interface{} {
	if p == nil {
		return nil
	}
	method := singboxSSMethod(p.Method)
	if method == "" {
		return nil
	}
	if p.PluginName != "" && !ssPluginSupportedBySingbox(p.PluginName) {
		return nil
	}
	out := map[string]interface{}{
		"type": "shadowsocks", "tag": "proxy",
		"server": p.Host, "server_port": p.Port, "method": method, "password": p.Password,
	}
	// ShadowTLS is not a plugin to sing-box but an outbound of its own, which
	// this one dials through (singboxCompanions puts it in the config).
	if isShadowTLSPlugin(p.PluginName) {
		if _, ok := parseShadowTLSOpts(p.PluginOpts); !ok {
			return nil
		}
		out["detour"] = shadowTLSTag
		return out
	}
	if p.PluginName != "" {
		out["plugin"] = singboxPluginName(p.PluginName)
		if p.PluginOpts != "" {
			out["plugin_opts"] = p.PluginOpts
		}
	}
	return out
}

// ── the TCP family ───────────────────────────────────────────────────────────

// singboxCarriesStream reports whether sing-box can make the connection a link
// describes. Everything sing-box has no equivalent for keeps the node on xray:
// xray's own transports (xhttp, mKCP — sing-box has no mKCP at all, so a VLESS
// mKCP link without TLS to a public address can't run anywhere now; Vair
// refuses it the same way), the raw "http" disguise over TLS, a finalmask, ECH
// or the gRPC :authority from a link, the
// certificate pin and name check (sing-box 1.14 pins public keys only), REALITY's
// post-quantum check, and REALITY without its public key (there is no handshake
// to make without it).
func singboxCarriesStream(sp *StreamParams) bool {
	if sp == nil {
		return false
	}
	switch sp.Network {
	case "tcp", "ws", "grpc", "h2", "httpupgrade", "quic":
	default:
		return false // xhttp, kcp, anything unknown
	}
	switch sp.Security {
	case "none", "tls":
	case "reality":
		if sp.PublicKey == "" || sp.Mldsa65Verify != "" {
			return false
		}
	default:
		return false
	}
	if sp.Network == "quic" && sp.Security != "tls" {
		return false
	}
	if sp.Network == "tcp" && sp.HeaderType != "" && sp.HeaderType != "none" {
		// The raw "http" disguise maps to sing-box's HTTP transport, which
		// without TLS is plain HTTP/1.1 and the same on the wire (singboxTransport).
		// With TLS that transport turns into HTTP/2, which the disguise isn't.
		if sp.HeaderType != "http" || sp.Security != "none" {
			return false
		}
	}
	if sp.FinalMask != "" && !finalMaskClientOnly(sp.FinalMask) {
		return false
	}
	return sp.ECH == "" && sp.Authority == "" && sp.PinnedCertSHA256 == "" && sp.VerifyCertName == ""
}

// fragmentsTLSHello reports whether a finalmask splits the TLS ClientHello.
func fragmentsTLSHello(fm string) bool {
	m := jsonObject(fm)
	list, _ := m["tcp"].([]interface{})
	for _, item := range list {
		mask, _ := item.(map[string]interface{})
		if t, _ := mask["type"].(string); !strings.EqualFold(t, "fragment") {
			continue
		}
		settings, _ := mask["settings"].(map[string]interface{})
		if p, _ := settings["packets"].(string); strings.EqualFold(p, "tlshello") {
			return true
		}
	}
	return false
}

// finalMaskClientOnly reports whether a link's finalmask (fm=) only does what
// the server never sees: fragmenting the first TCP packets and sending UDP
// noise ahead of the real datagrams — evasion on the client's side of the
// wire. sing-box can run such a link without it and still speak to the server;
// a mask that changes what the server reads (header-custom, salamander,
// mkcp-legacy, sudoku, xmc…) keeps the node on xray.
func finalMaskClientOnly(fm string) bool {
	m := jsonObject(fm)
	if m == nil {
		return false
	}
	allowed := map[string]string{"tcp": "fragment", "udp": "noise"}
	for k, v := range m {
		want, ok := allowed[k]
		if !ok {
			return false // quicParams, or something newer
		}
		list, ok := v.([]interface{})
		if !ok {
			return false
		}
		for _, item := range list {
			mask, ok := item.(map[string]interface{})
			if !ok {
				return false
			}
			if t, _ := mask["type"].(string); !strings.EqualFold(t, want) {
				return false
			}
		}
	}
	return true
}

// singboxTLS builds the tls block shared by the TCP-family outbounds; nil for a
// plaintext stream.
func singboxTLS(sp *StreamParams, host string) map[string]interface{} {
	if sp.Security != "tls" && sp.Security != "reality" {
		return nil
	}
	tls := map[string]interface{}{"enabled": true}
	if s := firstNonEmpty(sp.SNI, firstHost(sp.Host2), host); s != "" {
		tls["server_name"] = s
	}
	if sp.AllowInsecure && sp.Security == "tls" {
		tls["insecure"] = true
	}
	// WebSocket and HTTPUpgrade must not negotiate h2: sing-box asks for
	// http/1.1 on its own when no ALPN is given, as xray does.
	if sp.Network != "ws" && sp.Network != "httpupgrade" {
		if a := splitALPN(sp.ALPN); len(a) > 0 {
			tls["alpn"] = a
		}
	}
	// Not over QUIC, whose handshake is QUIC's own: sing-box refuses to dial
	// with uTLS there ("unsupported usage for uTLS"), after a config check that
	// passes.
	if sp.Network != "quic" {
		fp := strings.ToLower(sp.Fingerprint)
		if !singboxFingerprints[fp] {
			fp = defaultFingerprint
		}
		tls["utls"] = map[string]interface{}{"enabled": true, "fingerprint": fp}
	}
	// A link whose finalmask fragments the TLS ClientHello asks for exactly what
	// sing-box's own "fragment" does (finalMaskClientOnly let it through).
	if sp.Security == "tls" && fragmentsTLSHello(sp.FinalMask) {
		tls["fragment"] = true
	}
	if sp.Security == "reality" {
		reality := map[string]interface{}{"enabled": true, "public_key": sp.PublicKey}
		if sp.ShortID != "" {
			reality["short_id"] = sp.ShortID
		}
		tls["reality"] = reality
	}
	return tls
}

// singboxTransport maps the link's transport to sing-box's transport block.
// nil for plain TCP (sing-box has no transport object for it).
func singboxTransport(sp *StreamParams) map[string]interface{} {
	switch sp.Network {
	case "tcp":
		if sp.HeaderType == "http" {
			// xray's TCP "http" header disguise: one fake HTTP/1.1 request ahead of
			// the stream, one fake "200" response ahead of the answer. sing-box's
			// HTTP transport without TLS writes and reads exactly that (GET, as
			// xray's default request).
			t := map[string]interface{}{"type": "http", "method": "GET", "path": firstNonEmpty(sp.Path, "/")}
			if hosts := splitALPN(sp.Host2); len(hosts) > 0 {
				t["host"] = hosts
			}
			return t
		}
		return nil
	case "ws":
		t := map[string]interface{}{"type": "ws"}
		path, ed := splitEarlyData(firstNonEmpty(sp.Path, "/"))
		t["path"] = path
		if ed > 0 {
			// xray reads "?ed=N" off the path and sends the first N bytes in the
			// Sec-WebSocket-Protocol header; sing-box needs it said explicitly.
			t["max_early_data"] = ed
			t["early_data_header_name"] = "Sec-WebSocket-Protocol"
		}
		if sp.Host2 != "" {
			t["headers"] = map[string]interface{}{"Host": sp.Host2}
		}
		return t
	case "grpc":
		t := map[string]interface{}{"type": "grpc"}
		if sp.ServiceName != "" {
			t["service_name"] = sp.ServiceName
		}
		return t
	case "h2":
		t := map[string]interface{}{"type": "http"}
		if sp.Path != "" {
			t["path"] = sp.Path
		}
		if hosts := splitALPN(sp.Host2); len(hosts) > 0 {
			t["host"] = hosts
		}
		return t
	case "httpupgrade":
		// "?ed=N" is xray's early data here too, and sing-box has none for this
		// transport: it would send it to the server as part of the path.
		path, _ := splitEarlyData(firstNonEmpty(sp.Path, "/"))
		t := map[string]interface{}{"type": "httpupgrade", "path": path}
		if sp.Host2 != "" {
			t["host"] = sp.Host2
		}
		return t
	case "quic":
		return map[string]interface{}{"type": "quic"}
	}
	return nil
}

// splitEarlyData takes the "ed=N" early-data size off a WebSocket path
// ("/?ed=2048" → "/", 2048). Other query parameters stay in the path.
func splitEarlyData(path string) (string, int) {
	i := strings.IndexByte(path, '?')
	if i < 0 {
		return path, 0
	}
	q, err := url.ParseQuery(path[i+1:])
	if err != nil {
		return path, 0
	}
	ed, err := strconv.Atoi(q.Get("ed"))
	if err != nil || ed <= 0 {
		return path, 0
	}
	q.Del("ed")
	base := path[:i]
	if rest := q.Encode(); rest != "" {
		base += "?" + rest
	}
	return base, ed
}

func singboxOutboundVless(p *VlessParams) map[string]interface{} {
	if p == nil || p.hasVlessEncryption() || !singboxCarriesStream(&p.StreamParams) {
		return nil
	}
	out := map[string]interface{}{
		"type": "vless", "tag": "proxy",
		"server": p.Host, "server_port": p.Port, "uuid": p.UUID,
	}
	switch p.Flow {
	case "":
	case "xtls-rprx-vision", "xtls-rprx-vision-udp443":
		out["flow"] = "xtls-rprx-vision"
	default:
		return nil // the legacy XTLS flows exist nowhere any more
	}
	if tls := singboxTLS(&p.StreamParams, p.Host); tls != nil {
		out["tls"] = tls
	}
	if tr := singboxTransport(&p.StreamParams); tr != nil {
		out["transport"] = tr
	}
	return out
}

func singboxOutboundTrojan(p *TrojanParams) map[string]interface{} {
	if p == nil || !singboxCarriesStream(&p.StreamParams) {
		return nil
	}
	out := map[string]interface{}{
		"type": "trojan", "tag": "proxy",
		"server": p.Host, "server_port": p.Port, "password": p.Password,
	}
	if tls := singboxTLS(&p.StreamParams, p.Host); tls != nil {
		out["tls"] = tls
	}
	if tr := singboxTransport(&p.StreamParams); tr != nil {
		out["transport"] = tr
	}
	return out
}

func singboxOutboundVmess(p *VmessParams) map[string]interface{} {
	if p == nil || !singboxCarriesStream(&p.StreamParams) {
		return nil
	}
	out := map[string]interface{}{
		"type": "vmess", "tag": "proxy",
		"server": p.Host, "server_port": p.Port, "uuid": p.UUID, "alter_id": p.AlterID,
	}
	// xray takes a cipher it does not know for "auto"; sing-box stops on it.
	switch p.Scy {
	case "auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305", "aes-128-cfb":
		out["security"] = p.Scy
	}
	if tls := singboxTLS(&p.StreamParams, p.Host); tls != nil {
		out["tls"] = tls
	}
	if tr := singboxTransport(&p.StreamParams); tr != nil {
		out["transport"] = tr
	}
	return out
}

// singboxOutboundForNode returns the sing-box outbound for a node, or nil when
// sing-box can't carry it.
func singboxOutboundForNode(n *Node) map[string]interface{} {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case KindHysteria2:
		return singboxOutboundHysteria2(n.Hysteria2)
	case KindTUIC:
		return singboxOutboundTUIC(n.TUIC)
	case KindAnyTLS:
		return singboxOutboundAnyTLS(n.AnyTLS)
	case KindHysteria:
		return singboxOutboundHysteria(n.Hysteria)
	case KindSS:
		return singboxOutboundShadowsocks(n.SS)
	case KindVLESS:
		return singboxOutboundVless(n.Vless)
	case KindTrojan:
		return singboxOutboundTrojan(n.Trojan)
	case KindVMess:
		return singboxOutboundVmess(n.Vmess)
	}
	return nil
}

// buildSingboxTestConfig builds a probe config: one HTTP inbound + the node's
// proxy outbound (+ direct, + the ShadowTLS one it dials through). Returns nil
// when sing-box can't carry the node.
func buildSingboxTestConfig(n *Node, httpPort int) map[string]interface{} {
	out := singboxOutboundForNode(n)
	if out == nil {
		return nil
	}
	return map[string]interface{}{
		"log": map[string]interface{}{"level": "error", "timestamp": true},
		"inbounds": []interface{}{
			map[string]interface{}{"type": "http", "tag": "http-in", "listen": "127.0.0.1", "listen_port": httpPort},
		},
		"outbounds": append([]interface{}{
			out,
			map[string]interface{}{"type": "direct", "tag": "direct"},
		}, singboxCompanions(n)...),
	}
}
