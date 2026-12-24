package main

// xray.go — probe configs for xray-core, written for the xray the collector
// ships with (see download-engines.ps1). What changed in xray 26 and is
// reflected here:
//
//   - "allowInsecure" is gone: xray refuses to start with it. A config asking
//     for no certificate check runs on sing-box (engine.go); on xray the field
//     is never written. What xray has instead is the pin (pcs= →
//     pinnedPeerCertSha256) and the name to check (vcn= → verifyPeerCertByName).
//   - The HTTP/2 ("h2"/"http") and QUIC transports are removed; such configs
//     run on sing-box, which still has them.
//   - VLESS without TLS/REALITY and without VLESS Encryption, and Trojan
//     without TLS, are refused to a public address; those run on sing-box too.
//   - mKCP's header and seed moved to finalmask: the old obfuscation is now an
//     explicit "mkcp-legacy" udp mask (innermost first: the cipher, then the
//     header disguise). kcpSettings.header/seed are silently ignored now, so
//     writing them would produce a config that starts and never connects.
//   - The server's address, port and account stand in "settings" themselves;
//     the lists they were in are refused since 26.12.
//   - New link parameters carried through: VLESS Encryption (encryption=),
//     ECH (ech= → echConfigList), REALITY ML-DSA-65 (pqv= → mldsa65Verify),
//     xhttp mode/extra, gRPC mode/authority, and a full finalmask (fm=).

import (
	"fmt"
	"strings"
)

// defaultFingerprint is the uTLS fingerprint used when a link has no fp=:
// without one xray would use Go's own TLS stack, which DPI can fingerprint.
const defaultFingerprint = "chrome"

// kcpLegacyHeaders maps a link's mKCP headerType to the name of the matching
// mkcp-legacy disguise.
var kcpLegacyHeaders = map[string]string{
	"srtp":         "srtp",
	"utp":          "utp",
	"wechat-video": "wechat",
	"wechat":       "wechat",
	"dtls":         "dtls",
	"wireguard":    "wireguard",
	"dns":          "dns",
}

// xrayKCPFinalMask is the finalmask that reproduces an old-style mKCP link:
// the cipher (AES-128-GCM keyed by the seed, or the old default XOR when there
// is no seed) innermost, the header disguise around it.
func xrayKCPFinalMask(headerType, seed, host string) map[string]interface{} {
	cipher := map[string]interface{}{"type": "mkcp-legacy"}
	if seed != "" {
		cipher["settings"] = map[string]interface{}{"value": seed}
	}
	udp := []interface{}{cipher}
	if h, ok := kcpLegacyHeaders[strings.ToLower(headerType)]; ok {
		settings := map[string]interface{}{"header": h}
		if h == "dns" && host != "" {
			settings["value"] = host // the domain the disguise queries
		}
		udp = append(udp, map[string]interface{}{"type": "mkcp-legacy", "settings": settings})
	}
	return map[string]interface{}{"udp": udp}
}

// xrayStreamSettings builds the shared streamSettings stanza for the xray
// TCP-family outbounds (VLESS / Trojan / VMess).
func xrayStreamSettings(sp *StreamParams) map[string]interface{} {
	network := sp.Network
	if network == "" {
		network = "tcp"
	}
	security := sp.Security
	if security == "" {
		security = "none"
	}
	stream := map[string]interface{}{"network": network, "security": security}
	switch network {
	case "tcp":
		if sp.HeaderType == "http" {
			req := map[string]interface{}{"path": []string{firstNonEmpty(sp.Path, "/")}}
			if sp.Host2 != "" {
				req["headers"] = map[string]interface{}{"Host": splitALPN(sp.Host2)}
			}
			stream["tcpSettings"] = map[string]interface{}{
				"header": map[string]interface{}{"type": "http", "request": req},
			}
		}
	case "ws":
		ws := map[string]interface{}{"path": firstNonEmpty(sp.Path, "/")}
		if sp.Host2 != "" {
			// An independent "host": "host" inside "headers" is deprecated.
			ws["host"] = sp.Host2
		}
		stream["wsSettings"] = ws
	case "grpc":
		g := map[string]interface{}{
			"serviceName": sp.ServiceName,
			// multi is one connection carrying many streams, gun one per stream.
			// The server decides which it speaks; a mismatch fails the handshake.
			"multiMode": strings.EqualFold(sp.Mode, "multi"),
		}
		if sp.Authority != "" {
			g["authority"] = sp.Authority
		}
		stream["grpcSettings"] = g
	case "httpupgrade":
		hu := map[string]interface{}{"path": firstNonEmpty(sp.Path, "/")}
		if sp.Host2 != "" {
			hu["host"] = sp.Host2
		}
		stream["httpupgradeSettings"] = hu
	case "xhttp":
		sh := map[string]interface{}{"path": firstNonEmpty(sp.Path, "/")}
		if sp.Host2 != "" {
			sh["host"] = sp.Host2
		}
		// auto (the default), packet-up, stream-up, stream-one.
		if sp.Mode != "" {
			sh["mode"] = sp.Mode
		}
		// extra= carries the rest of xhttpSettings (padding, xmux, a separate
		// download leg…) as a JSON object; xray merges it.
		if extra := jsonObject(sp.Extra); extra != nil {
			sh["extra"] = extra
		}
		stream["xhttpSettings"] = sh
	case "kcp":
		stream["kcpSettings"] = map[string]interface{}{}
		stream["finalmask"] = xrayKCPFinalMask(sp.HeaderType, sp.Seed, sp.Host2)
	}
	// An explicit finalmask from the link is the whole description: it wins over
	// the one derived for mKCP above.
	if fm := jsonObject(sp.FinalMask); fm != nil {
		stream["finalmask"] = fm
	}

	fingerprint := sp.Fingerprint
	if fingerprint == "" {
		fingerprint = defaultFingerprint
	}
	switch security {
	case "tls":
		// Like v2rayN: with no sni= the TLS name is the Host header's — for a CDN
		// config dialled by IP that is the only name the edge will answer to.
		tls := map[string]interface{}{
			"serverName":  firstNonEmpty(sp.SNI, firstHost(sp.Host2)),
			"fingerprint": fingerprint,
		}
		if alpn := splitALPN(sp.ALPN); len(alpn) > 0 {
			tls["alpn"] = alpn
		}
		if sp.PinnedCertSHA256 != "" {
			tls["pinnedPeerCertSha256"] = sp.PinnedCertSHA256
		}
		if sp.VerifyCertName != "" {
			tls["verifyPeerCertByName"] = sp.VerifyCertName
		}
		if sp.ECH != "" {
			tls["echConfigList"] = sp.ECH
		}
		stream["tlsSettings"] = tls
	case "reality":
		r := map[string]interface{}{
			"serverName": sp.SNI, "fingerprint": fingerprint,
			"publicKey": sp.PublicKey, "shortId": sp.ShortID, "spiderX": sp.SpiderX,
		}
		if sp.Mldsa65Verify != "" {
			r["mldsa65Verify"] = sp.Mldsa65Verify
		}
		stream["realitySettings"] = r
	}
	return stream
}

// The server is written straight into "settings": xray 26.12.22 refuses the older
// lists of servers ("vnext", "servers").

func xrayOutboundVless(p *VlessParams) map[string]interface{} {
	settings := map[string]interface{}{"address": p.Host, "port": p.Port, "id": p.UUID, "encryption": "none"}
	if p.hasVlessEncryption() {
		settings["encryption"] = p.Encryption
	}
	if p.Flow != "" {
		settings["flow"] = p.Flow
	}
	return map[string]interface{}{"tag": "proxy", "protocol": "vless", "settings": settings, "streamSettings": xrayStreamSettings(&p.StreamParams)}
}

func xrayOutboundTrojan(p *TrojanParams) map[string]interface{} {
	settings := map[string]interface{}{"address": p.Host, "port": p.Port, "password": p.Password}
	return map[string]interface{}{"tag": "proxy", "protocol": "trojan", "settings": settings, "streamSettings": xrayStreamSettings(&p.StreamParams)}
}

func xrayOutboundVmess(p *VmessParams) map[string]interface{} {
	settings := map[string]interface{}{"address": p.Host, "port": p.Port, "id": p.UUID, "security": p.Scy}
	// VMess has no REALITY: whatever its link says, the stream is TLS or nothing.
	sp := p.StreamParams
	sp.PublicKey, sp.ShortID, sp.SpiderX, sp.Mldsa65Verify = "", "", "", ""
	return map[string]interface{}{"tag": "proxy", "protocol": "vmess", "settings": settings, "streamSettings": xrayStreamSettings(&sp)}
}

// xraySSMethods are the Shadowsocks ciphers xray-core still implements. The
// stream ciphers (aes-*-cfb, rc4-md5, chacha20-ietf, …), aes-192-gcm and
// "none" are not among them; those run on sing-box.
var xraySSMethods = map[string]bool{
	"aes-128-gcm": true, "aes-256-gcm": true,
	"chacha20-poly1305": true, "chacha20-ietf-poly1305": true,
	"xchacha20-poly1305": true, "xchacha20-ietf-poly1305": true,
	"aead_aes_128_gcm": true, "aead_aes_256_gcm": true,
	"aead_chacha20_poly1305": true, "aead_xchacha20_poly1305": true,
	"2022-blake3-aes-128-gcm": true, "2022-blake3-aes-256-gcm": true,
	"2022-blake3-chacha20-poly1305": true,
}

func xrayOutboundShadowsocks(p *SSParams) map[string]interface{} {
	settings := map[string]interface{}{"address": p.Host, "port": p.Port, "method": p.Method, "password": p.Password}
	return map[string]interface{}{
		"tag": "proxy", "protocol": "shadowsocks", "settings": settings,
		"streamSettings": map[string]interface{}{"network": "tcp", "security": "none"},
	}
}

// hysteriaHopSeconds is how long a port is kept when hopping: Hysteria's own
// default.
const hysteriaHopSeconds = "30"

// xrayOutboundHysteria2 is Hysteria2 for a link that pins the server's
// certificate (pinSHA256=): xray checks the pin, and sing-box has nothing of
// the kind. Every other Hysteria2 link runs on sing-box.
func xrayOutboundHysteria2(p *Hysteria2Params) map[string]interface{} {
	if p == nil || p.PinSHA256 == "" {
		return nil
	}
	alpn := splitALPN(p.ALPN)
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	tls := map[string]interface{}{
		"serverName": firstNonEmpty(p.SNI, p.Host), "alpn": alpn, "pinnedPeerCertSha256": p.PinSHA256,
	}
	if p.ECH != "" {
		tls["echConfigList"] = p.ECH
	}
	stream := map[string]interface{}{
		"network":          "hysteria",
		"hysteriaSettings": map[string]interface{}{"version": 2, "auth": p.Password},
		"security":         "tls",
		"tlsSettings":      tls,
	}
	// Obfuscation and port hopping are masks over the packets in xray, applied
	// from the last to the first: hopping goes after the obfuscation.
	var masks []interface{}
	if p.ObfsType != "" {
		typ, set := p.ObfsType, map[string]interface{}{"password": p.ObfsPassword}
		if typ == "gecko" {
			// Salamander with the long packets split; the sizes are Hysteria's own.
			typ, set["packetSize"] = "salamander", "512-1200"
		}
		masks = append(masks, map[string]interface{}{"type": typ, "settings": set})
	}
	if hops := portRanges(p.Ports); len(hops) > 0 {
		ports := make([]string, 0, len(hops))
		for _, r := range hops {
			ports = append(ports, fmt.Sprintf("%d-%d", r[0], r[1]))
		}
		masks = append(masks, map[string]interface{}{"type": "udphop", "settings": map[string]interface{}{
			"mode": "intervalremote", "interval": hysteriaHopSeconds, "remotePorts": strings.Join(ports, ","),
		}})
	}
	finalmask := map[string]interface{}{}
	if len(masks) > 0 {
		finalmask["udp"] = masks
	}
	quic := map[string]interface{}{}
	if p.UpMbps > 0 {
		quic["brutalUp"] = fmt.Sprintf("%d mbps", p.UpMbps)
	}
	if p.DownMbps > 0 {
		quic["brutalDown"] = fmt.Sprintf("%d mbps", p.DownMbps)
	}
	if len(quic) > 0 {
		finalmask["quicParams"] = quic
	}
	if len(finalmask) > 0 {
		stream["finalmask"] = finalmask
	}
	return map[string]interface{}{
		"tag": "proxy", "protocol": "hysteria",
		"settings":       map[string]interface{}{"version": 2, "address": p.Host, "port": p.Port},
		"streamSettings": stream,
	}
}

func xrayOutboundForNode(n *Node) map[string]interface{} {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case KindVLESS:
		return xrayOutboundVless(n.Vless)
	case KindTrojan:
		return xrayOutboundTrojan(n.Trojan)
	case KindVMess:
		return xrayOutboundVmess(n.Vmess)
	case KindSS:
		return xrayOutboundShadowsocks(n.SS)
	case KindHysteria2:
		return xrayOutboundHysteria2(n.Hysteria2)
	}
	return nil
}

// buildXrayTestConfig builds a probe config: one HTTP inbound on httpPort and
// the node's proxy outbound. Returns nil for protocols xray
// doesn't carry (the caller routes those to sing-box).
func buildXrayTestConfig(n *Node, httpPort int) map[string]interface{} {
	ob := xrayOutboundForNode(n)
	if ob == nil {
		return nil
	}
	return map[string]interface{}{
		// "error": a config the engine rejects still prints the reason (on
		// stdout — runEngine captures it). No access log: one line per request
		// is noise for a probe.
		"log": map[string]interface{}{"loglevel": "error", "access": "none"},
		"inbounds": []interface{}{
			map[string]interface{}{
				"tag": "http", "listen": "127.0.0.1", "port": httpPort,
				"protocol": "http",
				"settings": map[string]interface{}{},
				"sniffing": map[string]interface{}{"enabled": false},
			},
		},
		"outbounds": []interface{}{ob}, // no rules: everything goes there
	}
}
