package main

import (
	"strings"
	"testing"
)

// A Clash / mihomo document with an entry of every kind the collector reads,
// and some it skips.
const clashDoc = `port: 7890
mixed-port: 7891
allow-lan: false
mode: rule
dns:
  enable: true
  nameserver: [https://1.1.1.1/dns-query]
proxies:
  - {name: "ss plain", type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: "p@ss:w+rd"}
  - name: ss obfs
    type: ss
    server: ss.example.com
    port: 8388
    cipher: chacha20-ietf-poly1305
    password: 123456
    plugin: obfs
    plugin-opts: {mode: tls, host: bing.com}
  - name: ss v2ray-plugin
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: x
    plugin: v2ray-plugin
    plugin-opts: {mode: websocket, tls: true, host: v.example.com, path: /ws, mux: false}
  - name: ss old cipher
    type: ss
    server: 1.2.3.4
    port: 8389
    cipher: aes-256-cfb
    password: x
  - name: "vmess ws tls 🇩🇪 A+B"
    type: vmess
    server: vm.example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    alterId: 0
    cipher: auto
    tls: true
    servername: vm.example.com
    skip-cert-verify: true
    network: ws
    ws-opts:
      path: /vm
      headers: {Host: vm.example.com}
      max-early-data: 2048
      early-data-header-name: Sec-WebSocket-Protocol
  - name: vmess h2
    type: vmess
    server: 1.2.3.4
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    alterId: 0
    cipher: auto
    tls: true
    network: h2
    h2-opts: {host: [h2.example.com], path: /h2}
  - name: vmess http disguise
    type: vmess
    server: 1.2.3.4
    port: 80
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    alterId: 0
    cipher: auto
    network: http
    http-opts:
      path: [/x]
      headers: {Host: [a.example.com]}
  - name: vmess grpc
    type: vmess
    server: 1.2.3.4
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    alterId: 0
    cipher: auto
    tls: true
    servername: g.example.com
    network: grpc
    grpc-opts: {grpc-service-name: gsvc}
  - name: vless reality
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    flow: xtls-rprx-vision
    tls: true
    servername: www.microsoft.com
    client-fingerprint: chrome
    reality-opts: {public-key: f0t9RFXG_pGhn8pfk3eo5ht1sjKXvnZSrgfvmrORpHY, short-id: ab}
  - name: vless ws insecure
    type: vless
    server: 104.16.1.1
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    servername: cdn.example.com
    skip-cert-verify: true
    alpn: [h2, http/1.1]
    network: ws
    ws-opts: {path: "/?ed=2048", headers: {Host: cdn.example.com}}
  - name: vless xhttp
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    servername: x.example.com
    fingerprint: "E3:B0:C4:42:98:FC:1C:14:9A:FB:F4:C8:99:6F:B9:24:27:AE:41:E4:64:9B:93:4C:A4:95:99:1B:78:52:B8:55"
    network: xhttp
    xhttp-opts: {path: /xh, host: x.example.com, mode: packet-up}
  - name: vless httpupgrade plain
    type: vless
    server: 1.2.3.4
    port: 80
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    network: ws
    ws-opts: {path: /hu, v2ray-http-upgrade: true}
  - {name: trojan tcp, type: trojan, server: t.example.com, port: 443, password: "tr#oj?an", sni: t.example.com}
  - name: trojan grpc insecure
    type: trojan
    server: 1.2.3.4
    port: 443
    password: pw
    sni: g.example.com
    skip-cert-verify: true
    network: grpc
    grpc-opts: {grpc-service-name: tg}
  - name: hy2
    type: hysteria2
    server: 1.2.3.4
    port: 443
    password: hypw
    sni: hy.example.com
    skip-cert-verify: true
    obfs: salamander
    obfs-password: ob
    up: "100 Mbps"
  - name: hy2 hopping only
    type: hysteria2
    server: 1.2.3.5
    ports: 20000-30000
    password: hypw
  - name: tuic v5
    type: tuic
    server: 1.2.3.4
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    password: tpw
    alpn: [h3]
    sni: tu.example.com
    congestion-controller: bbr
    udp-relay-mode: native
  - {name: tuic v4, type: tuic, server: 1.2.3.4, port: 443, token: tok}
  - name: anytls
    type: anytls
    server: 1.2.3.4
    port: 8443
    password: anypw
    client-fingerprint: firefox
    sni: any.example.com
    skip-cert-verify: true
  - {name: hy1, type: hysteria, server: 1.2.3.4, port: 443, auth-str: pw, up: "30 Mbps", down: 200, obfs: ob, sni: a.example.com, skip-cert-verify: true, ports: 1000-2000, protocol: udp}
  - name: ss shadow-tls
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: pw
    client-fingerprint: chrome
    plugin: shadow-tls
    plugin-opts: {host: cloud.example.com, password: stpw, version: 3}
  - {name: wg, type: wireguard, server: 1.2.3.4, port: 51820, private-key: k, public-key: k, ip: 10.0.0.2}
  - {name: socks, type: socks5, server: 1.2.3.4, port: 1080}
  - {name: ssr, type: ssr, server: 1.2.3.4, port: 1, cipher: x, password: x, obfs: plain, protocol: origin}
  - {name: no port, type: vless, server: 1.2.3.4, uuid: b831381d-6324-4d53-ad4f-8cda48b30811}
proxy-groups:
  - {name: auto, type: url-test, proxies: [hy2, tuic v5]}
rules:
  - MATCH,auto
`

func TestClashDocument(t *testing.T) {
	links, note, ok := clashConfigsInText(clashDoc)
	if !ok {
		t.Fatal("not recognised as a Clash document")
	}
	if len(links) != 20 {
		t.Errorf("got %d links, want 20:\n%s", len(links), strings.Join(links, "\n"))
	}
	for _, want := range []string{"20 of 25 proxies read", "wireguard ×1", "socks5 ×1", "ssr ×1", "tuic (TUIC v4 (token)) ×1", "vless (no port) ×1"} {
		if !strings.Contains(note, want) {
			t.Errorf("note %q lacks %q", note, want)
		}
	}
	byName := map[string]*Node{}
	for _, l := range links {
		n, err := parseNode(l)
		if err != nil {
			t.Fatalf("%s: %v", l, err)
		}
		byName[n.Name] = n
	}
	get := func(name string) *Node {
		n := byName[name]
		if n == nil {
			t.Fatalf("no %q among the links", name)
		}
		return n
	}
	if p := get("ss plain").SS; p.Method != "aes-256-gcm" || p.Password != "p@ss:w+rd" {
		t.Errorf("ss plain: %+v", p)
	}
	if p := get("ss obfs").SS; p.Password != "123456" || p.PluginName != "obfs-local" || p.PluginOpts != "obfs=tls;obfs-host=bing.com" {
		t.Errorf("ss obfs: %+v", p)
	}
	if p := get("ss v2ray-plugin").SS; p.PluginOpts != "mode=websocket;tls;host=v.example.com;path=/ws;mux=0" {
		t.Errorf("ss v2ray-plugin: %+v", p)
	}
	if p := get("vmess ws tls 🇩🇪 A+B").Vmess; p.Network != "ws" || p.Path != "/vm?ed=2048" || p.Host2 != "vm.example.com" || !p.AllowInsecure || p.Security != "tls" {
		t.Errorf("vmess ws: %+v", p.StreamParams)
	}
	if p := get("vmess h2").Vmess; p.Network != "h2" || p.Path != "/h2" || p.Host2 != "h2.example.com" {
		t.Errorf("vmess h2: %+v", p.StreamParams)
	}
	if p := get("vmess http disguise").Vmess; p.Network != "tcp" || p.HeaderType != "http" || p.Path != "/x" || p.Host2 != "a.example.com" {
		t.Errorf("vmess http: %+v", p.StreamParams)
	}
	if p := get("vmess grpc").Vmess; p.Network != "grpc" || p.ServiceName != "gsvc" || p.SNI != "g.example.com" {
		t.Errorf("vmess grpc: %+v", p.StreamParams)
	}
	if p := get("vless reality").Vless; p.Security != "reality" || p.PublicKey == "" || p.ShortID != "ab" || p.Flow != "xtls-rprx-vision" || p.SNI != "www.microsoft.com" || p.Fingerprint != "chrome" {
		t.Errorf("vless reality: %+v", p)
	}
	if p := get("vless ws insecure").Vless; !p.AllowInsecure || p.ALPN != "h2,http/1.1" || p.Path != "/?ed=2048" {
		t.Errorf("vless ws insecure: %+v", p.StreamParams)
	}
	if p := get("vless xhttp").Vless; p.Network != "xhttp" || p.Mode != "packet-up" || !validCertPins(p.PinnedCertSHA256) {
		t.Errorf("vless xhttp: %+v", p.StreamParams)
	}
	if p := get("vless httpupgrade plain").Vless; p.Network != "httpupgrade" || p.Security != "none" {
		t.Errorf("vless httpupgrade: %+v", p.StreamParams)
	}
	if p := get("trojan tcp").Trojan; p.Password != "tr#oj?an" || p.Security != "tls" || p.SNI != "t.example.com" {
		t.Errorf("trojan tcp: %+v", p)
	}
	if p := get("hy2").Hysteria2; p.Password != "hypw" || p.ObfsType != "salamander" || p.ObfsPassword != "ob" || !p.Insecure {
		t.Errorf("hy2: %+v", p)
	}
	if n := get("hy2 hopping only"); n.Port != 20000 || n.Hysteria2.Ports != "20000-30000" {
		t.Errorf("hy2 hopping: port %d, %q", n.Port, n.Hysteria2.Ports)
	}
	if p := get("hy2").Hysteria2; p.UpMbps != 100 || p.DownMbps != 0 {
		t.Errorf("hy2 speed: %d %d", p.UpMbps, p.DownMbps)
	}
	if p := get("hy1").Hysteria; p.Auth != "pw" || p.UpMbps != 30 || p.DownMbps != 200 || p.Obfs != "ob" || !p.Insecure || p.Ports != "1000-2000" {
		t.Errorf("hy1: %+v", p)
	}
	if p := get("ss shadow-tls").SS; p.PluginName != "shadow-tls" || p.PluginOpts != "host=cloud.example.com;password=stpw;version=3;fp=chrome" {
		t.Errorf("ss shadow-tls: %+v", p)
	}
	if p := get("tuic v5").TUIC; p.Password != "tpw" || p.CongestionControl != "bbr" || p.UDPRelayMode != "native" {
		t.Errorf("tuic: %+v", p)
	}
	if p := get("anytls").AnyTLS; p.Password != "anypw" || p.Fingerprint != "firefox" || !p.Insecure || p.Port != 8443 {
		t.Errorf("anytls: %+v", p)
	}

	// Every link through the engine it would run on, when the engines are here.
	xray, singbox := testEngines(t)
	if xray == "" || singbox == "" {
		return
	}
	for _, l := range links {
		n := mustParse(t, l)
		if r := nodeUnsupportedReason(n); r != "" {
			t.Errorf("%s: unsupported: %s", n.Name, r)
			continue
		}
		engine, _ := engineDecision(n)
		bin, cfg := xray, buildXrayTestConfig(n, 18888)
		if engine == engineSingbox {
			bin, cfg = singbox, buildSingboxTestConfig(n, 18888)
		}
		if msg := engineCheck(t, engine, bin, cfg); msg != "" {
			t.Errorf("%s (%s): %s", n.Name, engine, msg)
		}
	}
}

func TestClashInSources(t *testing.T) {
	lines, _ := extractConfigLines(clashDoc, "test")
	if len(lines) != 20 {
		t.Errorf("a Clash source gave %d configs, want 20", len(lines))
	}
	// A list of links that mentions proxies is still a list of links.
	list := "# proxies: free\nvless://" + testUUID + "@1.2.3.4:443?security=tls#a\ntrojan://pw@1.2.3.4:443#b\n"
	if lines, _ := extractConfigLines(list, "test"); len(lines) != 2 {
		t.Errorf("link list: got %d", len(lines))
	}
	if _, _, ok := clashConfigsInText("proxies: [\n  broken"); ok {
		t.Error("broken YAML taken as a Clash document")
	}
	// Clash and links merge with dedup: the same server from both is one key.
	links, _, _ := clashConfigsInText("proxies:\n  - {name: a, type: trojan, server: t.example.com, port: 443, password: pw, sni: t.example.com}\n")
	if canonicalKey(links[0]) != canonicalKey("trojan://pw@t.example.com:443?sni=t.example.com&type=tcp#other") {
		t.Errorf("clash link and share link should dedup: %s", links[0])
	}
}
