package main

// Tests for the link parsers, the engine choice, dedup and — when the engines
// sit next to the sources (download-engines.ps1) — for the configs themselves:
// every probe config is run through the real xray (`run -test`) or sing-box
// (`check`), and TestEndToEnd pings through local xray / sing-box servers.
//
//	go test ./...            unit tests + engine checks (skipped without engines)
//	go test -run EndToEnd -v the local-server probes only

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testUUID = "b831381d-6324-4d53-ad4f-8cda48b30811"

// testEngines points the collector at the engines in the source folder, or in
// the one COLLECTOR_ENGINES names, and returns their paths ("" for a missing one).
func testEngines(t *testing.T) (xray, singbox string) {
	t.Helper()
	abs := func(name string) string {
		p, err := filepath.Abs(filepath.Join(os.Getenv("COLLECTOR_ENGINES"), name))
		if err != nil {
			return ""
		}
		if _, err := os.Stat(p); err != nil {
			return ""
		}
		return p
	}
	xray, singbox = abs("xray.exe"), abs("sing-box.exe")
	if xray == "" {
		xray = abs("xray")
	}
	if singbox == "" {
		singbox = abs("sing-box")
	}
	app.xrayBin, app.singboxBin = xray, singbox
	return xray, singbox
}

func mustParse(t *testing.T, raw string) *Node {
	t.Helper()
	n, err := parseNode(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return n
}

func vmessLinkOf(m map[string]interface{}) string {
	b, _ := json.Marshal(m)
	return "vmess://" + base64.StdEncoding.EncodeToString(b)
}

// ─────────────────────────── parsing ────────────────────────────

func TestParseVlessNewParams(t *testing.T) {
	extra := url.QueryEscape(`{"xPaddingBytes":"100-1000","noGRPCHeader":true}`)
	raw := "vless://" + testUUID + "@1.2.3.4:443?type=xhttp&security=tls&sni=a.example.com&mode=packet-up&extra=" + extra +
		"&pcs=AB:cd&vcn=b.example.com&ech=" + url.QueryEscape("cloudflare-ech.com+https://1.1.1.1/dns-query") +
		"&encryption=mlkem768x25519plus.native.0rtt.KEY#name"
	p := mustParse(t, raw).Vless
	if p.Network != "xhttp" || p.Mode != "packet-up" || p.SNI != "a.example.com" {
		t.Fatalf("stream: %+v", p.StreamParams)
	}
	if jsonObject(p.Extra) == nil {
		t.Fatalf("extra not a JSON object: %q", p.Extra)
	}
	if p.PinnedCertSHA256 != "AB:cd" || p.VerifyCertName != "b.example.com" || !strings.Contains(p.ECH, "+https://") {
		t.Fatalf("tls: %+v", p.StreamParams)
	}
	if !p.hasVlessEncryption() {
		t.Fatalf("encryption not read: %q", p.Encryption)
	}
	if n := mustParse(t, "vless://"+testUUID+"@h:1?type=raw"); n.Network != "tcp" || n.Vless.hasVlessEncryption() {
		t.Fatalf("raw should read as tcp, encryption none: %+v", n.Vless)
	}
	if n := mustParse(t, "vless://"+testUUID+"@h:1?type=splithttp"); n.Network != "xhttp" {
		t.Fatalf("splithttp should read as xhttp, got %s", n.Network)
	}
	if n := mustParse(t, "vless://"+testUUID+"@h:1?type=http&security=tls"); n.Network != "h2" {
		t.Fatalf("type=http should read as h2, got %s", n.Network)
	}
	if n := mustParse(t, "trojan://pw@h:443?insecure=true"); !n.Trojan.AllowInsecure || n.Security != "tls" {
		t.Fatalf("trojan insecure/default tls: %+v", n.Trojan.StreamParams)
	}
}

func TestParseVmessJSONTypes(t *testing.T) {
	kcp := mustParse(t, vmessLinkOf(map[string]interface{}{
		"v": "2", "ps": "k", "add": "1.2.3.4", "port": "443", "id": testUUID, "net": "mkcp", "type": "wechat-video", "path": "seed1",
	})).Vmess
	if kcp.Network != "kcp" || kcp.HeaderType != "wechat-video" || kcp.Seed != "seed1" || kcp.Path != "" {
		t.Fatalf("kcp: %+v", kcp.StreamParams)
	}
	grpc := mustParse(t, vmessLinkOf(map[string]interface{}{
		"add": "1.2.3.4", "port": 443, "id": testUUID, "net": "grpc", "type": "multi", "path": "svc", "host": "auth.example.com", "tls": "tls", "insecure": "1",
	})).Vmess
	if grpc.Mode != "multi" || grpc.ServiceName != "svc" || grpc.Authority != "auth.example.com" || grpc.Host2 != "" || !grpc.AllowInsecure {
		t.Fatalf("grpc: %+v", grpc.StreamParams)
	}
	tcp := mustParse(t, vmessLinkOf(map[string]interface{}{
		"add": "1.2.3.4", "port": 80, "id": testUUID, "net": "tcp", "type": "http", "host": "a.com", "path": "/x", "tls": false,
	})).Vmess
	if tcp.HeaderType != "http" || tcp.Security != "none" {
		t.Fatalf("tcp http: %+v", tcp.StreamParams)
	}
}

// ─────────────────────────── engine choice ──────────────────────

func TestEngineChoice(t *testing.T) {
	cases := []struct {
		raw         string
		withSB      string // engine with sing-box available
		withoutSB   string // engine without it
		unsupported bool
	}{
		{"vless://" + testUUID + "@1.2.3.4:443?type=tcp&security=reality&pbk=k&sid=ab&sni=a.com&flow=xtls-rprx-vision", engineXray, engineXray, false},
		{"vless://" + testUUID + "@1.2.3.4:443?type=ws&security=tls&sni=a.com&allowInsecure=1", engineSingbox, engineXray, false},
		{"vless://" + testUUID + "@1.2.3.4:443?type=xhttp&security=tls&sni=a.com&allowInsecure=1", engineXray, engineXray, false},
		{"vless://" + testUUID + "@1.2.3.4:443?type=ws&security=tls&allowInsecure=1&pcs=" + strings.Repeat("ab", 32), engineXray, engineXray, false},
		{"vless://" + testUUID + "@1.2.3.4:80?type=ws&path=/", engineSingbox, engineSingbox, false},
		{"vless://" + testUUID + "@example.com:80?type=tcp", engineSingbox, engineSingbox, false},
		{"vless://" + testUUID + "@10.0.0.1:80?type=tcp", engineXray, engineXray, false},
		{"vless://" + testUUID + "@1.2.3.4:80?type=tcp&encryption=mlkem768x25519plus.native.0rtt.k", engineXray, engineXray, false},
		{"vless://" + testUUID + "@1.2.3.4:80?type=xhttp", engineXray, engineXray, true},
		{"vless://" + testUUID + "@1.2.3.4:443?type=http&security=tls&sni=a.com", engineSingbox, engineSingbox, false},
		{"vless://" + testUUID + "@1.2.3.4:443?security=xtls&flow=xtls-rprx-direct", engineXray, engineXray, true},
		{"trojan://pw@1.2.3.4:80?security=none", engineSingbox, engineSingbox, false},
		{"trojan://pw@1.2.3.4:443?type=grpc&serviceName=g&sni=a.com", engineXray, engineXray, false},
		{"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@1.2.3.4:8388", engineXray, engineXray, false},
		{"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-cfb:pw")) + "@1.2.3.4:8388", engineSingbox, engineSingbox, false},
		{"ss://" + base64.RawURLEncoding.EncodeToString([]byte("bf-cfb:pw")) + "@1.2.3.4:8388", engineXray, engineXray, true},
		{"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dhttp", engineSingbox, engineSingbox, false},
		{"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@1.2.3.4:8388/?plugin=kcptun", engineXray, engineXray, true},
		{"hy2://pw@1.2.3.4:443?sni=a.com&obfs=salamander&obfs-password=o", engineSingbox, engineSingbox, false},
		{"anytls://pw@1.2.3.4:443/?sni=a.com&insecure=1", engineSingbox, engineSingbox, false},
		{"tuic://" + testUUID + ":pw@1.2.3.4:443?congestion_control=bbr", engineSingbox, engineSingbox, false},
		{"vless://" + testUUID + "@1.2.3.4:443?security=tls&pcs=notahash", engineXray, engineXray, true},
		// xray counts only TLS/REALITY or VLESS Encryption as encryption, and
		// sing-box has neither mKCP nor the raw HTTP disguise.
		{"vless://" + testUUID + "@1.2.3.4:443?type=kcp&seed=abc", engineXray, engineXray, true},
		{"vless://" + testUUID + "@1.2.3.4:80?type=tcp&headerType=http", engineSingbox, engineSingbox, false},
		{"vless://" + testUUID + "@1.2.3.4:443?type=tcp&headerType=http&security=tls&allowInsecure=1", engineXray, engineXray, false},
		{"vless://" + testUUID + "@10.0.0.1:443?type=kcp&seed=abc", engineXray, engineXray, false},
		// From a live feed: "security=false", and a finalmask that only fragments
		// the client's first packets (the server never sees it).
		{"vless://" + testUUID + "@203.0.113.9:14430?fp=chrome&host=203.0.113.9&path=%2Fvless&security=false&type=ws", engineSingbox, engineSingbox, false},
		{"vless://" + testUUID + "@104.17.3.81:80?encryption=none&fm=" + url.QueryEscape(`{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","lengths":["0","104","1"]}},{"type":"fragment","settings":{"packets":"1-1"}}]}`) + "&fp=unsafe&host=a.com&path=%2Fw&security=none&type=ws", engineSingbox, engineSingbox, false},
		{"vless://" + testUUID + "@104.17.3.81:80?fm=" + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"x"}}]}`) + "&security=none&type=ws", engineXray, engineXray, true},
	}
	save := app.singboxBin
	defer func() { app.singboxBin = save }()
	for _, c := range cases {
		n := mustParse(t, c.raw)
		app.singboxBin = "sing-box"
		if got := engineForNode(n); got != c.withSB {
			t.Errorf("%s\n  with sing-box: engine %s, want %s", c.raw, got, c.withSB)
		}
		app.singboxBin = ""
		if got := engineForNode(n); got != c.withoutSB {
			t.Errorf("%s\n  without sing-box: engine %s, want %s", c.raw, got, c.withoutSB)
		}
		if got := nodeUnsupportedReason(n) != ""; got != c.unsupported {
			t.Errorf("%s\n  unsupported = %v (%q), want %v", c.raw, got, nodeUnsupportedReason(n), c.unsupported)
		}
	}
}

// ─────────────────────────── builders ───────────────────────────

func TestXrayBuilderNoRemovedFields(t *testing.T) {
	n := mustParse(t, "vless://"+testUUID+"@1.2.3.4:443?type=ws&security=tls&host=cdn.example.com&allowInsecure=1&path=%2F%3Fed%3D2048")
	b, _ := json.Marshal(buildXrayTestConfig(n, 1080))
	s := string(b)
	for _, bad := range []string{"allowInsecure", `"headers":{"Host"`, `"settings":{"domainStrategy"`, `"auth":"noauth"`} {
		if strings.Contains(s, bad) {
			t.Errorf("xray config carries %s: %s", bad, s)
		}
	}
	if !strings.Contains(s, `"serverName":"cdn.example.com"`) {
		t.Errorf("serverName should fall back to the Host header: %s", s)
	}
}

func TestXrayKCPFinalMask(t *testing.T) {
	n := mustParse(t, "vless://"+testUUID+"@1.2.3.4:443?type=kcp&headerType=wechat-video&seed=abc")
	b, _ := json.Marshal(buildXrayTestConfig(n, 1080))
	s := string(b)
	want := `"finalmask":{"udp":[{"settings":{"value":"abc"},"type":"mkcp-legacy"},{"settings":{"header":"wechat"},"type":"mkcp-legacy"}]}`
	if !strings.Contains(s, want) {
		t.Fatalf("kcp finalmask: %s", s)
	}
	if strings.Contains(s, `"seed"`) || strings.Contains(s, `"header":{"type"`) {
		t.Fatalf("legacy kcpSettings fields written: %s", s)
	}
}

func TestSingboxEarlyData(t *testing.T) {
	if p, ed := splitEarlyData("/ws?ed=2048"); p != "/ws" || ed != 2048 {
		t.Fatalf("got %q %d", p, ed)
	}
	if p, ed := splitEarlyData("/ws?ed=2048&x=1"); p != "/ws?x=1" || ed != 2048 {
		t.Fatalf("got %q %d", p, ed)
	}
	if p, ed := splitEarlyData("/ws"); p != "/ws" || ed != 0 {
		t.Fatalf("got %q %d", p, ed)
	}
}

// ─────────────────────────── dedup ──────────────────────────────

func TestCanonicalKey(t *testing.T) {
	same := [][2]string{
		{"vless://" + testUUID + "@Host.com:443?type=ws&security=tls&path=/&sni=a.com#x",
			"vless://" + strings.ToUpper(testUUID) + "@host.com:443?sni=a.com&security=tls&path=%2F&type=ws#y"},
		{"vless://" + testUUID + "@h:443?type=raw", "vless://" + testUUID + "@h:443?type=tcp&encryption=none"},
		{"vless://" + testUUID + "@h:443?type=xhttp&mode=auto", "vless://" + testUUID + "@h:443?type=splithttp"},
		{"vless://" + testUUID + "@h:443?security=tls&alpn=http/1.1,h2", "vless://" + testUUID + "@h:443?security=tls&alpn=h2,http/1.1"},
		{"vless://" + testUUID + "@h:443?security=tls&pcs=AB:CD", "vless://" + testUUID + "@h:443?security=tls&pcs=abcd"},
	}
	for _, c := range same {
		if canonicalKey(c[0]) != canonicalKey(c[1]) {
			t.Errorf("should be one config:\n  %s\n  %s", c[0], c[1])
		}
	}
	differ := [][2]string{
		{"vless://" + testUUID + "@h:443?security=tls", "vless://" + testUUID + "@h:443?security=tls&allowInsecure=1"},
		{"vless://" + testUUID + "@h:443?type=xhttp", "vless://" + testUUID + "@h:443?type=xhttp&mode=packet-up"},
		{"vless://" + testUUID + "@h:443?type=xhttp", "vless://" + testUUID + "@h:443?type=xhttp&extra=%7B%7D"},
		{"vless://" + testUUID + "@h:80", "vless://" + testUUID + "@h:80?encryption=mlkem768x25519plus.native.0rtt.k"},
		{"vless://" + testUUID + "@h:443?type=kcp&seed=a", "vless://" + testUUID + "@h:443?type=kcp&seed=b"},
		{"vless://" + testUUID + "@h:443?type=grpc&serviceName=s", "vless://" + testUUID + "@h:443?type=grpc&serviceName=s&mode=multi"},
		{"vless://" + testUUID + "@h:443?security=reality&pbk=k", "vless://" + testUUID + "@h:443?security=reality&pbk=k&pqv=v"},
		{"vless://" + testUUID + "@h:443?security=tls", "vless://" + testUUID + "@h:443?security=tls&ech=AAAA"},
	}
	for _, c := range differ {
		if canonicalKey(c[0]) == canonicalKey(c[1]) {
			t.Errorf("should be two configs:\n  %s\n  %s", c[0], c[1])
		}
	}
}

// ─────────────────────────── engine errors ──────────────────────

func TestEngineFailure(t *testing.T) {
	xrayOut := "Xray 26.11.9 (Xray, Penetrates Everything.)\nA unified platform for anti-censorship.\n" +
		"2026/11/27 17:46:14.249308 [Warning] common/errors: The feature WebSocket transport is deprecated\n" +
		"Failed to start: main: failed to load config files: [x.json] > infra/conf: failed to build outbound config with tag proxy > infra/conf: vless without TLS or other encryption is prohibited unless the server address is a private IP or domain\n"
	if got := engineFailure(xrayOut); got != "vless without TLS or other encryption is prohibited unless the server address is a private IP or domain" {
		t.Errorf("xray: %q", got)
	}
	insecure := "Failed to start: main: … > common/errors: The feature \"allowInsecure\" has been removed and migrated to \"pinnedPeerCertSha256\"(pcs)"
	if got := engineFailure(insecure); !strings.HasPrefix(got, "allowInsecure was removed") {
		t.Errorf("allowInsecure: %q", got)
	}
	sb := "\x1b[31mFATAL\x1b[0m[0000] create service: initialize outbound[0]: unknown method: rc4\n"
	if got := engineFailure(sb); got != "[0000] create service: initialize outbound[0]: unknown method: rc4" && got != "create service: initialize outbound[0]: unknown method: rc4" {
		t.Errorf("sing-box: %q", got)
	}
}

func TestVersionOlder(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"26.3.27", "26.11.9", true}, {"26.11.9", "26.11.9", false}, {"1.13.14", "1.14.5", true}, {"1.15.0-alpha.14", "1.14.5", false}, {"25.12.8", "26.1.1", true}} {
		if got := versionOlder(c.a, c.b); got != c.want {
			t.Errorf("versionOlder(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

// ─────────────────────────── real engines ───────────────────────

// engineCheck runs a probe config through the engine's own config check and
// returns its complaint ("" when the config is accepted).
func engineCheck(t *testing.T, engine, bin string, cfg map[string]interface{}) string {
	t.Helper()
	path := writeTempJSON(t, cfg)
	var cmd *exec.Cmd
	if engine == engineSingbox {
		cmd = exec.Command(bin, "check", "--disable-color", "-c", path)
	} else {
		cmd = exec.Command(bin, "run", "-test", "-c", path)
	}
	out, err := cmd.CombinedOutput()
	if engine == engineXray {
		if strings.Contains(string(out), "Configuration OK") {
			return ""
		}
		return engineFailure(string(out))
	}
	if err != nil {
		return engineFailure(string(out))
	}
	return ""
}

// testLinks is a cross-section of the links found in public lists, old and new.
func testLinks(t *testing.T, xray string) []string {
	enc := "mlkem768x25519plus.native.0rtt.j7Z_2zZ3AB2LWqSQSkCDJ7FpPO3g5CCbedobbt2d5mE"
	pqv := "LytxrF4WWQo3YO9m5ItGWSvzL774qv-uOBKiVqweVzLQR7fz-BJj0B6F7KWcjYJklzWu_EY1wVlPLb01JZ_tSr4bKxe8O35N9W6auWpxIl2Y5pnp"
	if xray != "" {
		// A real ML-DSA-65 verify key (the one above is cut short for xray's check).
		if out, err := exec.Command(xray, "mldsa65").CombinedOutput(); err == nil {
			if m := regexp.MustCompile(`Verify:\s*(\S+)`).FindSubmatch(out); m != nil {
				pqv = string(m[1])
			}
		}
	}
	ss := func(m string) string { return base64.RawURLEncoding.EncodeToString([]byte(m + ":pw")) }
	ss22 := base64.RawURLEncoding.EncodeToString([]byte("2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA=="))
	u := testUUID
	return []string{
		"vless://" + u + "@1.2.3.4:443?type=tcp&security=reality&pbk=f0t9RFXG_pGhn8pfk3eo5ht1sjKXvnZSrgfvmrORpHY&sid=ab&sni=www.microsoft.com&fp=chrome&flow=xtls-rprx-vision#reality",
		"vless://" + u + "@1.2.3.4:443?type=tcp&security=reality&pbk=f0t9RFXG_pGhn8pfk3eo5ht1sjKXvnZSrgfvmrORpHY&sid=ab&sni=a.com&pqv=" + pqv + "#reality-pqv",
		"vless://" + u + "@1.2.3.4:443?type=xhttp&security=reality&pbk=f0t9RFXG_pGhn8pfk3eo5ht1sjKXvnZSrgfvmrORpHY&sni=a.com&mode=stream-one#xhttp-reality",
		"vless://" + u + "@104.16.1.1:443?type=ws&security=tls&host=a.example.com&sni=a.example.com&path=%2F%3Fed%3D2048&allowInsecure=1&fp=randomized#cf-insecure",
		"vless://" + u + "@104.16.1.1:443?type=ws&security=tls&host=a.example.com&path=%2F&alpn=h2,http/1.1#cf",
		"vless://" + u + "@1.2.3.4:80?type=ws&path=%2Fws&host=a.com#plain-public",
		"vless://" + u + "@1.2.3.4:80?type=httpupgrade&path=%2Fhu&host=a.com#hu-plain",
		"vless://" + u + "@10.0.0.1:80?type=tcp#plain-private",
		"vless://" + u + "@1.2.3.4:80?type=tcp&encryption=" + enc + "#vless-enc",
		"vless://" + u + "@1.2.3.4:443?type=xhttp&security=tls&sni=a.com&mode=packet-up&extra=" + url.QueryEscape(`{"xPaddingBytes":"100-1000","noGRPCHeader":true}`) + "#xhttp-extra",
		"vless://" + u + "@1.2.3.4:443?type=grpc&security=tls&sni=a.com&serviceName=g&mode=multi&authority=a.com&alpn=h2#grpc",
		"vless://" + u + "@1.2.3.4:443?type=http&security=tls&sni=a.com&path=%2Fh2&host=a.com#h2",
		"vless://" + u + "@1.2.3.4:443?type=quic&security=tls&sni=a.com#quic",
		"vless://" + u + "@10.0.0.1:443?type=kcp&headerType=wechat-video&seed=abc#kcp",
		"vless://" + u + "@10.0.0.1:443?type=kcp&headerType=dns&host=example.com#kcp-dns",
		"vless://" + u + "@10.0.0.1:443?type=kcp#kcp-plain",
		"vless://" + u + "@1.2.3.4:443?type=kcp&security=tls&sni=a.com#kcp-tls",
		"vless://" + u + "@1.2.3.4:443?type=tcp&security=tls&sni=a.com&pcs=" + strings.Repeat("e3", 32) + "&vcn=b.com#pin",
		"vless://" + u + "@1.2.3.4:443?type=tcp&security=tls&sni=a.com&ech=" + url.QueryEscape("cloudflare-ech.com+https://1.1.1.1/dns-query") + "#ech",
		"vless://" + u + "@1.2.3.4:443?type=tcp&security=tls&sni=a.com&fm=" + url.QueryEscape(`{"udp":[{"type":"noise"}]}`) + "#fm",
		"vless://" + u + "@1.2.3.4:443?type=ws&security=tls&sni=a.com&allowInsecure=1&fm=" + url.QueryEscape(`{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","lengths":["0","104","1"]}}]}`) + "#fm-frag-insecure",
		"vless://" + u + "@1.2.3.4:443?type=ws&security=tls&sni=a.com&fm=" + url.QueryEscape(`{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"100-200","interval":"10-20"}}]}`) + "#fm-frag-xray",
		"vless://" + u + "@10.0.0.1:80?type=tcp&headerType=http&host=a.com&path=%2F#tcp-http",
		"vless://" + u + "@1.2.3.4:80?type=tcp&headerType=http&host=a.com&path=%2F#tcp-http-public",
		"trojan://pw@1.2.3.4:80?security=none&type=tcp&headerType=http&host=a.com#trojan-tcp-http-public",
		"trojan://pw@1.2.3.4:443?type=ws&security=tls&sni=a.com&path=%2F#trojan-ws",
		"trojan://pw@1.2.3.4:443?type=grpc&serviceName=g&sni=a.com&allowInsecure=1#trojan-grpc-insecure",
		"trojan://pw@1.2.3.4:80?security=none&type=tcp#trojan-plain",
		vmessLinkOf(map[string]interface{}{"v": "2", "ps": "vm-ws", "add": "1.2.3.4", "port": "443", "id": u, "aid": "0", "net": "ws", "host": "a.com", "path": "/", "tls": "tls", "sni": "a.com"}),
		vmessLinkOf(map[string]interface{}{"v": "2", "ps": "vm-insecure", "add": "1.2.3.4", "port": 443, "id": u, "net": "ws", "host": "a.com", "path": "/", "tls": "tls", "insecure": "1"}),
		vmessLinkOf(map[string]interface{}{"v": "2", "ps": "vm-h2", "add": "1.2.3.4", "port": 443, "id": u, "net": "h2", "host": "a.com", "path": "/", "tls": "tls"}),
		vmessLinkOf(map[string]interface{}{"v": "2", "ps": "vm-kcp", "add": "1.2.3.4", "port": 443, "id": u, "net": "kcp", "type": "srtp", "path": "seed"}),
		vmessLinkOf(map[string]interface{}{"v": "2", "ps": "vm-tcp-http", "add": "1.2.3.4", "port": 80, "id": u, "net": "tcp", "type": "http", "host": "a.com", "path": "/x"}),
		vmessLinkOf(map[string]interface{}{"v": "2", "ps": "vm-aid", "add": "1.2.3.4", "port": 80, "id": u, "aid": 64, "net": "tcp"}),
		"ss://" + ss("aes-256-gcm") + "@1.2.3.4:8388#ss-gcm",
		"ss://" + ss("chacha20-poly1305") + "@1.2.3.4:8388#ss-chacha",
		"ss://" + ss22 + "@1.2.3.4:8388#ss2022",
		"ss://" + ss("aes-256-cfb") + "@1.2.3.4:8388#ss-cfb",
		"ss://" + ss("rc4-md5") + "@1.2.3.4:8388#ss-rc4",
		"ss://" + ss("none") + "@1.2.3.4:8388#ss-none",
		"ss://" + ss("aes-256-gcm") + "@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Da.com#ss-obfs",
		"ss://" + ss("aes-256-gcm") + "@1.2.3.4:8388/?plugin=v2ray-plugin%3Btls%3Bhost%3Da.com#ss-v2ray-plugin",
		"hysteria2://pw@1.2.3.4:443?sni=a.com&insecure=1&obfs=salamander&obfs-password=o#hy2",
		"hy2://pw@example.com:443#hy2-domain",
		"hy2://pw@1.2.3.4:443,20000-30000/?sni=a.com&obfs=salamander&obfs-password=o&up=20&down=100&pinSHA256=" + strings.Repeat("e3", 32) + "#hy2-pinned",
		"hy2://pw@1.2.3.4:443,20000-30000/?sni=a.com&up=20&down=100%20Mbps#hy2-hopping",
		"hysteria://1.2.3.4:443?auth=a&peer=a.com&upmbps=30&downmbps=200&obfs=xplus&obfsParam=ob&mport=20000-30000#hy1",
		"ss://" + ss("aes-256-gcm") + "@1.2.3.4:443/?plugin=shadow-tls%3Bhost%3Da.com%3Bpassword%3Dp%3Bversion%3D3#ss-shadowtls",
		"tuic://" + u + ":pw@1.2.3.4:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=a.com#tuic",
		"anytls://letmein@example.com/?sni=real.example.com#anytls",
		"anytls://pw@1.2.3.4:8443/?sni=a.com&insecure=1&fp=firefox&alpn=h2,http/1.1#anytls-fp",
		"anytls://pw@1.2.3.4:8443?fp=unsafe#anytls-unknown-fp",
	}
}

func TestEngineAcceptsConfigs(t *testing.T) {
	xray, singbox := testEngines(t)
	if xray == "" || singbox == "" {
		t.Skip("xray.exe / sing-box.exe not next to the sources (download-engines.ps1)")
	}
	for _, raw := range testLinks(t, xray) {
		n := mustParse(t, raw)
		if r := nodeUnsupportedReason(n); r != "" {
			t.Errorf("%s: unexpectedly unsupported: %s", n.Name, r)
			continue
		}
		engine, why := engineDecision(n)
		var cfg map[string]interface{}
		bin := xray
		if engine == engineSingbox {
			cfg, bin = buildSingboxTestConfig(n, 18888), singbox
		} else {
			cfg = buildXrayTestConfig(n, 18888)
		}
		if cfg == nil {
			t.Errorf("%s: no %s config", n.Name, engine)
			continue
		}
		if msg := engineCheck(t, engine, bin, cfg); msg != "" {
			b, _ := json.Marshal(cfg["outbounds"].([]interface{})[0])
			t.Errorf("%s (%s): %s rejects the config: %s\n  %s", n.Name, why, engine, msg, b)
		}
	}
}

// ─────────────────────────── end to end ─────────────────────────

// selfSigned writes an ECDSA P-256 certificate for name (Hysteria2's Chrome
// parrot can't verify Ed25519) and returns the files and the DER's SHA-256.
func selfSigned(t *testing.T, dir, name string) (certFile, keyFile, sha string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	sum := sha256.Sum256(der)
	return certFile, keyFile, hex.EncodeToString(sum[:])
}

// writeTempJSON puts a config into a file that goes away with the test.
func writeTempJSON(t *testing.T, cfg map[string]interface{}) string {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func startServer(t *testing.T, bin string, args []string, cfg map[string]interface{}, ports ...int) {
	t.Helper()
	path := writeTempJSON(t, cfg)
	out := &limitedWriter{max: 16384}
	cmd := exec.Command(bin, append(args, path)...)
	cmd.Stdout, cmd.Stderr = out, out
	hideProcessAttr(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for _, p := range ports {
		if !waitForPort(context.Background(), p, 10*time.Second) {
			t.Fatalf("%s server didn't open port %d:\n%s", filepath.Base(bin), p, out.String())
		}
	}
}

func freePort(t *testing.T) int {
	p, err := findFreePort()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestEndToEnd pings through local xray and sing-box servers, one link per
// path the engine choice can take — so the generated client configs are proven
// to carry traffic, not only to pass the engines' config check.
func TestEndToEnd(t *testing.T) {
	xray, singbox := testEngines(t)
	if xray == "" || singbox == "" {
		t.Skip("xray.exe / sing-box.exe not next to the sources (download-engines.ps1)")
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer target.Close()
	settingsMu.Lock()
	saved := appSettings
	appSettings.PingTestURL = target.URL + "/generate_204"
	settingsMu.Unlock()
	defer func() { settingsMu.Lock(); appSettings = saved; settingsMu.Unlock() }()

	dir := t.TempDir()
	certFile, keyFile, certSHA := selfSigned(t, dir, "test.local")

	// VLESS Encryption pair from xray itself.
	var dec, enc string
	if out, err := exec.Command(xray, "vlessenc").CombinedOutput(); err == nil {
		d := regexp.MustCompile(`"decryption": "(mlkem768x25519plus\.native\.[^"]+)"`).FindSubmatch(out)
		e := regexp.MustCompile(`"encryption": "(mlkem768x25519plus\.native\.[^"]+)"`).FindSubmatch(out)
		if d != nil && e != nil {
			dec, enc = string(d[1]), string(e[1])
		}
	}

	pWS, pTLS, pKCP, pXH, pEnc, pHdr := freePort(t), freePort(t), freePort(t), freePort(t), freePort(t), freePort(t)
	tlsSrv := map[string]interface{}{"certificates": []interface{}{map[string]interface{}{"certificateFile": certFile, "keyFile": keyFile}}}
	vlessIn := func(port int, stream map[string]interface{}, decryption string) map[string]interface{} {
		return map[string]interface{}{
			"listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings":       map[string]interface{}{"clients": []interface{}{map[string]interface{}{"id": testUUID}}, "decryption": decryption},
			"streamSettings": stream,
		}
	}
	inbounds := []interface{}{
		vlessIn(pWS, map[string]interface{}{"network": "ws", "wsSettings": map[string]interface{}{"path": "/ws"}}, "none"),
		vlessIn(pTLS, map[string]interface{}{"network": "ws", "security": "tls", "tlsSettings": tlsSrv, "wsSettings": map[string]interface{}{"path": "/ws"}}, "none"),
		vlessIn(pKCP, map[string]interface{}{"network": "kcp", "kcpSettings": map[string]interface{}{},
			"finalmask": xrayKCPFinalMask("wechat-video", "s33d", "")}, "none"),
		vlessIn(pXH, map[string]interface{}{"network": "xhttp", "xhttpSettings": map[string]interface{}{"path": "/xh", "mode": "packet-up"}}, "none"),
		vlessIn(pHdr, map[string]interface{}{"network": "tcp", "tcpSettings": map[string]interface{}{
			"header": map[string]interface{}{"type": "http", "request": map[string]interface{}{"path": []string{"/hdr"}}}}}, "none"),
	}
	ports := []int{pWS, pTLS, pXH, pHdr}
	if dec != "" {
		inbounds = append(inbounds, vlessIn(pEnc, map[string]interface{}{"network": "tcp"}, dec))
		ports = append(ports, pEnc)
	}
	startServer(t, xray, []string{"run", "-c"}, map[string]interface{}{
		"log":      map[string]interface{}{"loglevel": "warning"},
		"inbounds": inbounds,
		// xray 26's freedom blocks private destinations by default; the test's
		// target is on loopback.
		"outbounds": []interface{}{map[string]interface{}{"protocol": "freedom",
			"settings": map[string]interface{}{"finalRules": []interface{}{
				map[string]interface{}{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}}},
	}, ports...)

	pH2, pHy, pSS, pAny := freePort(t), freePort(t), freePort(t), freePort(t)
	pHy1, pQUIC, pST, pSTin := freePort(t), freePort(t), freePort(t), freePort(t)
	// The site whose handshake a ShadowTLS connection borrows (TLS 1.3).
	site := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer site.Close()
	siteHost, sitePortS, _ := net.SplitHostPort(site.Listener.Addr().String())
	sitePort, _ := strconv.Atoi(sitePortS)
	sbTLS := map[string]interface{}{"enabled": true, "server_name": "test.local", "certificate_path": certFile, "key_path": keyFile}
	startServer(t, singbox, []string{"run", "--disable-color", "-c"}, map[string]interface{}{
		"log": map[string]interface{}{"level": "warn"},
		"inbounds": []interface{}{
			map[string]interface{}{"type": "vless", "listen": "127.0.0.1", "listen_port": pH2,
				"users": []interface{}{map[string]interface{}{"uuid": testUUID}}, "tls": sbTLS,
				"transport": map[string]interface{}{"type": "http", "path": "/h2"}},
			map[string]interface{}{"type": "hysteria2", "listen": "127.0.0.1", "listen_port": pHy,
				"users": []interface{}{map[string]interface{}{"password": "hy"}},
				"obfs":  map[string]interface{}{"type": "salamander", "password": "obfs"},
				"tls":   map[string]interface{}{"enabled": true, "alpn": []string{"h3"}, "certificate_path": certFile, "key_path": keyFile}},
			map[string]interface{}{"type": "shadowsocks", "listen": "127.0.0.1", "listen_port": pSS,
				"method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA=="},
			map[string]interface{}{"type": "anytls", "listen": "127.0.0.1", "listen_port": pAny,
				"users": []interface{}{map[string]interface{}{"name": "u", "password": "any-pass"}}, "tls": sbTLS},
			map[string]interface{}{"type": "hysteria", "listen": "127.0.0.1", "listen_port": pHy1,
				"up_mbps": 100, "down_mbps": 100, "obfs": "ob",
				"users": []interface{}{map[string]interface{}{"name": "u", "auth_str": "s3cret"}},
				"tls":   map[string]interface{}{"enabled": true, "alpn": []string{"hysteria"}, "certificate_path": certFile, "key_path": keyFile}},
			map[string]interface{}{"type": "vless", "listen": "127.0.0.1", "listen_port": pQUIC,
				"users": []interface{}{map[string]interface{}{"uuid": testUUID}}, "tls": sbTLS,
				"transport": map[string]interface{}{"type": "quic"}},
			map[string]interface{}{"type": "shadowtls", "listen": "127.0.0.1", "listen_port": pST, "version": 3,
				"users":     []interface{}{map[string]interface{}{"name": "u", "password": "stpw"}},
				"handshake": map[string]interface{}{"server": siteHost, "server_port": sitePort},
				"detour":    "ss-in"},
			map[string]interface{}{"type": "shadowsocks", "tag": "ss-in", "listen": "127.0.0.1", "listen_port": pSTin,
				"method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA=="},
		},
		"outbounds": []interface{}{map[string]interface{}{"type": "direct"}},
	}, pH2, pSS, pAny, pST)

	itoa := strconv.Itoa
	u := testUUID
	cases := []struct {
		name, raw, engine string
	}{
		{"vless ws (private, plain) on xray", "vless://" + u + "@127.0.0.1:" + itoa(pWS) + "?type=ws&path=%2Fws", engineXray},
		{"vless ws tls allowInsecure + ed on sing-box", "vless://" + u + "@127.0.0.1:" + itoa(pTLS) + "?type=ws&security=tls&sni=test.local&path=%2Fws%3Fed%3D2048&allowInsecure=1", engineSingbox},
		{"vless ws tls pinned (pcs) on xray", "vless://" + u + "@127.0.0.1:" + itoa(pTLS) + "?type=ws&security=tls&sni=test.local&path=%2Fws&pcs=" + certSHA, engineXray},
		{"vless mKCP legacy masks on xray", "vless://" + u + "@127.0.0.1:" + itoa(pKCP) + "?type=kcp&headerType=wechat-video&seed=s33d", engineXray},
		{"vless xhttp packet-up on xray", "vless://" + u + "@127.0.0.1:" + itoa(pXH) + "?type=xhttp&path=%2Fxh&mode=packet-up", engineXray},
		{"vless h2 on sing-box", "vless://" + u + "@127.0.0.1:" + itoa(pH2) + "?type=http&security=tls&sni=test.local&path=%2Fh2&allowInsecure=1", engineSingbox},
		{"hysteria2 salamander on sing-box", "hy2://hy@127.0.0.1:" + itoa(pHy) + "?sni=test.local&insecure=1&obfs=salamander&obfs-password=obfs", engineSingbox},
		{"ss2022 on xray", "ss://" + base64.RawURLEncoding.EncodeToString([]byte("2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA==")) + "@127.0.0.1:" + itoa(pSS), engineXray},
		{"anytls on sing-box", "anytls://any-pass@127.0.0.1:" + itoa(pAny) + "/?sni=test.local&insecure=1", engineSingbox},
		{"hysteria v1 on sing-box", "hysteria://127.0.0.1:" + itoa(pHy1) + "?auth=s3cret&peer=test.local&insecure=1&upmbps=50&downmbps=50&obfs=xplus&obfsParam=ob", engineSingbox},
		{"hysteria2 pinned on xray", "hy2://hy@127.0.0.1:" + itoa(pHy) + "?sni=test.local&obfs=salamander&obfs-password=obfs&pinSHA256=" + certSHA, engineXray},
		{"hysteria2 with a speed and hopping", "hy2://hy@127.0.0.1:" + itoa(pHy) + "?sni=test.local&insecure=1&obfs=salamander&obfs-password=obfs&up=50&down=50&mport=" + itoa(pHy), engineSingbox},
		{"vless quic on sing-box", "vless://" + u + "@127.0.0.1:" + itoa(pQUIC) + "?type=quic&security=tls&sni=test.local&allowInsecure=1", engineSingbox},
	}
	if enc != "" {
		cases = append(cases, struct{ name, raw, engine string }{"vless encryption on xray",
			"vless://" + u + "@127.0.0.1:" + itoa(pEnc) + "?type=tcp&encryption=" + url.QueryEscape(enc), engineXray})
	}
	// sing-box's HTTP transport standing in for xray's TCP "http" disguise. On a
	// loopback address xray would carry it itself, so sing-box is forced here.
	t.Run("vless tcp http disguise via sing-box (forced)", func(t *testing.T) {
		n := mustParse(t, "vless://"+u+"@127.0.0.1:"+itoa(pHdr)+"?type=tcp&headerType=http&host=a.com&path=%2Fhdr")
		port := freePort(t)
		cfg := buildSingboxTestConfig(n, port)
		if cfg == nil {
			t.Fatal("sing-box can't carry the link")
		}
		delay := int64(-1)
		err := runEngine(context.Background(), engineSingbox, singbox, cfg, port, pingTestBudget(),
			func(ctx context.Context, tr *http.Transport) error {
				d, e := measurePing(ctx, tr)
				delay = d
				return e
			})
		if err != nil || delay < 0 {
			t.Fatalf("ping failed: %v", err)
		}
	})
	for name, works := range map[string]bool{"stpw": true, "nope": false} {
		t.Run("shadowtls, password "+name, func(t *testing.T) {
			port := freePort(t)
			cfg := buildSingboxTestConfig(mustParse(t, shadowTLSLink(pST, "shadow-tls;host=example.com;password="+name+";version=3")), port)
			// The test site's certificate is its own; a real camouflage site's
			// is not, and is checked.
			cfg["outbounds"].([]interface{})[2].(map[string]interface{})["tls"].(map[string]interface{})["insecure"] = true
			err := runEngine(context.Background(), engineSingbox, singbox, cfg, port, pingTestBudget(),
				func(ctx context.Context, tr *http.Transport) error {
					_, e := measurePing(ctx, tr)
					return e
				})
			if (err == nil) != works {
				t.Fatalf("ping: %v", err)
			}
		})
	}
	// What must NOT ping: a wrong AnyTLS password, and a server that isn't
	// there at all — with an http:// ping address the engine itself answers
	// (xray 503, sing-box 502), which used to count as a round trip.
	dead := freePort(t)
	for _, c := range []struct{ name, raw string }{
		{"anytls wrong password", "anytls://wrong@127.0.0.1:" + itoa(pAny) + "/?sni=test.local&insecure=1"},
		{"hysteria2, another certificate pinned", "hy2://hy@127.0.0.1:" + itoa(pHy) + "?sni=test.local&obfs=salamander&obfs-password=obfs&pinSHA256=" + strings.Repeat("ab", 32)},
		{"dead server via xray", "vless://" + u + "@127.0.0.1:" + itoa(dead) + "?type=tcp"},
		{"dead server via sing-box", "anytls://x@127.0.0.1:" + itoa(dead) + "/?insecure=1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var delay int64 = -1
			err := withEngine(context.Background(), mustParse(t, c.raw), pingTestBudget(), func(ctx context.Context, tr *http.Transport) error {
				d, e := measurePing(ctx, tr)
				delay = d
				return e
			})
			if err == nil && delay >= 0 {
				t.Fatalf("pinged (%d ms) — it should have failed", delay)
			}
			t.Logf("failed as it should: %v", err)
		})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := mustParse(t, c.raw)
			if got := engineForNode(n); got != c.engine {
				t.Fatalf("engine %s, want %s", got, c.engine)
			}
			var delay int64
			err := withEngine(context.Background(), n, pingTestBudget(), func(ctx context.Context, tr *http.Transport) error {
				d, e := measurePing(ctx, tr)
				delay = d
				return e
			})
			if err != nil || delay < 0 {
				t.Fatalf("ping failed: %v (delay %d)", err, delay)
			}
			t.Logf("ok, %d ms", delay)
		})
	}
}
