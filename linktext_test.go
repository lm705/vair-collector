package main

// After Vair's vair/internal/link/linktext_test.go: how a link is taken apart
// before its protocol is looked at.

import (
	"encoding/base64"
	"testing"
)

// The name of a link: where it starts, whatever is in it and in front of it.
func TestNamesAreReadWhole(t *testing.T) {
	const ss = "ss://YWVzLTEyOC1nY206cGFzcw@example.com:443"
	for _, c := range []struct{ raw, name string }{
		{"vless://" + testUUID + "@example.com:443?type=tcp#DE #1", "DE #1"},
		{ss + "#DE #1", "DE #1"},
		{ss + "#fast @channel #2", "fast @channel #2"},
		{"ss://" + base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:pass@example.com:443")) + "#a@b:1#2", "a@b:1#2"},
		{"trojan://pw@example.com:443#Is it fast?", "Is it fast?"},
		{"trojan://pw@example.com:443?type=ws&path=/a@b:1#n#2", "n#2"},
		{"trojan://pw@example.com#no port", "no port"},
		{"hysteria2://pw@example.com:443#100%zz", "100%zz"},
		{"tuic://" + testUUID + ":pw@example.com:443#100%zz", "100%zz"},
		{"vless://" + testUUID + "@example.com:443#My+server", "My server"},
		{"vless://" + testUUID + "@example.com:443#a%20+%20b", "a + b"},
		{"vless://" + testUUID + "@example.com:443#a + b", "a + b"},
	} {
		if n := mustParse(t, c.raw); n.Name != c.name {
			t.Errorf("%s: name %q, want %q", c.raw, n.Name, c.name)
		}
	}
}

// A rename replaces the whole name, and is read back as it was written.
func TestRenameKeepsTheServerAndTheName(t *testing.T) {
	for _, raw := range []string{
		"vless://" + testUUID + "@example.com:443?type=tcp#DE #1",
		"trojan://8r<[9'l6hAO#8ZQi@example.com:443?type=ws#DE #1",
		"trojan://a#b@example.com:443#x@y",
		"ss://aes-128-gcm:p#w@example.com:443#x#y",
		"ss://YWVzLTEyOC1nY206cGFzcw@example.com:443#x#y",
		"hy2://pw@example.com:443",
		"hysteria://example.com:443?auth=a#x",
		"tuic://" + testUUID + ":pw@example.com:443#x",
		"anytls://pw@example.com:443/#x",
		"vmess://" + testUUID + "@example.com:443?type=tcp#x#y",
		vmessLinkOf(map[string]interface{}{"ps": "inner", "add": "example.com", "port": 443, "id": testUUID}),
	} {
		was := mustParse(t, raw)
		for _, name := range []string{"A+B", "DE #2", "50% off?", "My server", "a@b:1", "Нидерланды 🇳🇱"} {
			out := setNodeName(raw, name)
			n := mustParse(t, out)
			if n.Name != name {
				t.Errorf("%s renamed to %q reads %q (%s)", raw, name, n.Name, out)
			}
			if canonicalKey(out) != canonicalKey(raw) || n.Host != was.Host {
				t.Errorf("%s renamed to %q is another server: %s", raw, name, out)
			}
			if nodeBody(out) != nodeBody(raw) || nodeBody(nodeBody(raw)) != nodeBody(raw) {
				t.Errorf("%s: the body changed with the name", raw)
			}
		}
	}
}

// A "+" in the user part of a link is a plus; "#", "?" and "@" may be the
// password's.
func TestOddPasswords(t *testing.T) {
	std := base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:\xfb\xef\xbepass>>")) // has "+" in it
	if n := mustParse(t, "ss://"+std+"@example.com:443#n"); n.SS.Method != "aes-128-gcm" {
		t.Errorf("method %q", n.SS.Method)
	}
	if n := mustParse(t, "ss://2022-blake3-aes-128-gcm:AAAA+BBB/A==@example.com:443"); n.SS.Password != "AAAA+BBB/A==" {
		t.Errorf("Shadowsocks 2022 key %q", n.SS.Password)
	}
	for raw, want := range map[string]string{
		"trojan://a?b@example.com:443?type=ws#n":            "a?b",
		"trojan://a#b@example.com:443#n":                    "a#b",
		"trojan://a@b@example.com:443":                      "a@b",
		"trojan://pw@example.com:443/?type=ws&path=/@x:1#n": "pw",
	} {
		if n := mustParse(t, raw); n.Trojan.Password != want || n.Host != "example.com" || n.Port != 443 {
			t.Errorf("%s: password %q at %s:%d", raw, n.Trojan.Password, n.Host, n.Port)
		}
	}
}

// A parameter net/url would drop in silence is kept.
func TestOddParametersAreRead(t *testing.T) {
	n := mustParse(t, "ss://YWVzLTEyOC1nY206cGFzcw@example.com:443?plugin=obfs-local;obfs=tls#n")
	if n.SS.PluginName != "obfs-local" || n.SS.PluginOpts != "obfs=tls" {
		t.Errorf("plugin %q %q", n.SS.PluginName, n.SS.PluginOpts)
	}
	if n := mustParse(t, "vless://"+testUUID+"@example.com:443?type=ws&path=/a;b%&host=h.example#n"); n.Vless.Path != "/a;b%" || n.Vless.Host2 != "h.example" {
		t.Errorf("path %q host %q", n.Vless.Path, n.Vless.Host2)
	}
	const ech = "a.example+https://192.0.2.1/dns-query"
	if n := mustParse(t, "vless://"+testUUID+"@example.com:443?security=tls&ech="+ech+"#n"); n.Vless.ECH != ech {
		t.Errorf("ech %q", n.Vless.ECH)
	}
}

func TestBrokenLinks(t *testing.T) {
	for _, port := range []string{"0", "65536", "99999"} {
		if _, err := parseNode("vless://" + testUUID + "@example.com:" + port); err == nil {
			t.Errorf("port %s accepted", port)
		}
	}
	if _, err := parseNode("vless://example.com:443"); err == nil {
		t.Error("a vless link without a UUID accepted")
	}
	// One field of the wrong type does not cost the server.
	n := mustParse(t, vmessLinkOf(map[string]interface{}{
		"v": 2, "ps": 123, "add": "example.com", "port": "8443", "id": testUUID, "net": "ws", "path": "/p", "host": []string{"a.example"},
	}))
	if n.Host != "example.com" || n.Port != 8443 || n.Network != "ws" || n.Vmess.Path != "/p" {
		t.Errorf("got %s:%d %s %q", n.Host, n.Port, n.Network, n.Vmess.Path)
	}
}

// Hysteria's own way to write port hopping: in the address.
func TestHysteria2MultiPort(t *testing.T) {
	for _, c := range []struct {
		addr, ports string
		port        int
	}{
		{"example.com:443,20000-30000", "443,20000-30000", 443},
		{"example.com:20000-30000", "20000-30000", 20000},
		{"[2001:db8::1]:443,5000-6000", "443,5000-6000", 443},
		{"example.com:443", "", 443},
		{"example.com", "", 443},
	} {
		n := mustParse(t, "hysteria2://pw@"+c.addr+"/?sni=a.example#n")
		if n.Port != c.port || n.Hysteria2.Ports != c.ports || n.Hysteria2.SNI != "a.example" {
			t.Errorf("%s: port %d, hopping %q, sni %q", c.addr, n.Port, n.Hysteria2.Ports, n.Hysteria2.SNI)
		}
	}
}

// Links run together on one line are taken apart; a scheme inside a link's
// query is the link's own.
func TestLinksRunTogether(t *testing.T) {
	a, b := "ss://YWVzLTEyOC1nY206cGFzcw@example.com:443", "vless://"+testUUID+"@example.com:443?type=ws&path=/ss://1.2.3.4:80"
	for in, want := range map[string][]string{
		a + "#one" + b + "#two":       {a + "#one", b + "#two"},
		a + " junk #My name":          {a + "#My name"},
		b + "#n":                      {b + "#n"},
		"vless://" + a + "#x":         {a + "#x"},
		a + "#see https://t.me/x now": {a + "#see https://t.me/x now"},
	} {
		if got := splitConfigURLs(in); toJSON(got) != toJSON(want) {
			t.Errorf("%s:\n  got  %q\n  want %q", in, got, want)
		}
	}
}
