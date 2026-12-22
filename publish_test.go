package main

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// testGeo is a resolver with the GeoLite2 databases from the source folder; the
// test is skipped without them.
func testGeo(t *testing.T) *GeoResolver {
	t.Helper()
	country, err := OpenMMDB(countryDBFile)
	if err != nil {
		t.Skip("GeoLite2 databases not next to the sources")
	}
	asn, err := OpenMMDB(asnDBFile)
	if err != nil {
		t.Skip("GeoLite2 databases not next to the sources")
	}
	wl := &cidrSet{}
	wl.add(netip.MustParsePrefix("5.255.255.0/24")) // Yandex
	return &GeoResolver{countryDB: country, asnDB: asn, cidrWhitelist: wl, dnsCache: map[string]string{"worker.example": "104.16.1.1", "ru.example": "5.255.255.5", "none.example": ""}}
}

func TestNameFor(t *testing.T) {
	g := testGeo(t)
	const google, cf, de = "8.8.8.8", "104.16.1.1", "88.198.0.1" // US, Cloudflare, Hetzner in Germany
	link := func(host, name string) string {
		return "vless://" + testUUID + "@" + host + ":443?security=tls&type=ws#" + escapeName(name)
	}
	for _, c := range []struct {
		what, raw, exit string
		cidrSource      bool
		want            string
	}{
		{"the exit address decides", link(google, "x"), de, false, "🇩🇪 Germany"},
		{"over the config's own name", link(google, "🇫🇷 France"), de, false, "🇩🇪 Germany"},
		{"no exit address: the own name", link(google, "🇫🇷 fast"), "", false, "🇫🇷 France"},
		{"no exit address, no name: the server's", link(google, "x"), "", false, "🇺🇸 United States"},
		{"a CDN in front", link("worker.example", "🇩🇪 DE"), "", false, "☁️ Anycast"},
		{"leaves through a CDN", link(google, "x"), cf, false, "☁️ Anycast"},
		{"Workers by name", "vless://" + testUUID + "@" + google + ":443?security=tls&type=ws&host=a.workers.dev#x", de, false, "☁️ Anycast"},
		{"REALITY's borrowed site is not the server's CDN", "vless://" + testUUID + "@" + google + ":443?security=reality&pbk=k&sni=a.pages.dev#x", de, false, "🇩🇪 Germany"},
		{"a name that says Russia", link(google, "Россия | Russia"), de, false, "🇷🇺 Russia"},
		{"on the whitelist", link("ru.example", "x"), de, false, "🇩🇪 Germany [CIDR]"},
		{"from a CIDR source", link(google, "x"), de, true, "🇩🇪 Germany [CIDR]"},
		{"an IPv6 server", link("[2a01:4f8::1]", "x"), "", false, "🇩🇪 Germany"},
		{"an IPv6 exit", link(google, "x"), "2a01:4f8::1", false, "🇩🇪 Germany"},
		{"Cloudflare over IPv6", link("[2606:4700::1111]", "x"), "", false, "☁️ Anycast"},
		{"nothing known", link("none.example", "@channel, join us"), "", false, ""},
		{"the UN is no country", link("none.example", "🇺🇳 @channel"), "", false, ""},
	} {
		if got, _ := g.NameFor(mustParse(t, c.raw), c.exit, c.cidrSource); got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
}

func TestCountryInAName(t *testing.T) {
	for name, want := range map[string]string{
		"🇺🇳 @channel 🇳🇱":              "NL",
		"join us @channel":            "",
		"US 01 | fast":                "US",
		"[UK] London":                 "GB",
		"USA, not usable":             "US",
		"unusable then usa":           "US",
		"France Norway":               "FR", // as long as each other: the first, every time
		"Norway France":               "NO",
		"South Korea via Korea":       "KR",
		"Marchad":                     "",
		"🇲🇴 x":                        "MO",
		"Chad's list, Czech Republic": "CZ",
	} {
		for i := 0; i < 20; i++ {
			if got, _ := parseCountryFromName(name); got != want {
				t.Errorf("%q: %q, want %q", name, got, want)
				break
			}
		}
	}
}

// A renamed link is the same server, and its name is where every client looks.
func TestRenameLink(t *testing.T) {
	const name = "🇩🇪 Germany [CIDR]"
	vmess := vmessLinkOf(map[string]interface{}{"v": "2", "ps": "old", "add": "example.com", "port": 443, "id": testUUID,
		"net": "ws", "path": "/a?b=1&c=<2>", "tls": "tls", "custom": map[string]interface{}{"kept": true}})
	for _, raw := range []string{vmess, vmess + "#another", "vmess://" + testUUID + "@example.com:443?type=ws#x",
		"vless://" + testUUID + "@example.com:443?type=ws#DE #1", "ss://YWVzLTEyOC1nY206cGFzcw@example.com:443"} {
		out := renameLink(raw, name)
		if n := mustParse(t, out); n.Name != name {
			t.Errorf("%s: reads %q", out, n.Name)
		}
		if canonicalKey(out) != canonicalKey(raw) {
			t.Errorf("%s became another server: %s", raw, out)
		}
	}
	// v2rayN and v2rayNG decode everything after "vmess://": a "#name" there
	// lost them the server.
	out := renameLink(vmess+"#another", name)
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(out, "vmess://"))
	var j map[string]interface{}
	if err != nil || json.Unmarshal(b, &j) != nil {
		t.Fatalf("not base64 of JSON: %s (%v)", out, err)
	}
	if j["ps"] != name || j["path"] != "/a?b=1&c=<2>" || j["port"] != float64(443) || j["custom"] == nil {
		t.Errorf("fields: %s", b)
	}
}

func TestPublishedFile(t *testing.T) {
	savedGeo := geo
	settingsMu.Lock()
	saved := appSettings
	appSettings = defaultSettings()
	settingsMu.Unlock()
	app.mu.Lock()
	savedE, savedS := app.entries, app.sources
	app.mu.Unlock()
	defer func() {
		geo = savedGeo
		settingsMu.Lock()
		appSettings = saved
		settingsMu.Unlock()
		app.mu.Lock()
		app.entries, app.sources = savedE, savedS
		app.mu.Unlock()
	}()
	geo = testGeo(t)
	entry := func(host, exit string, delay int64, speed float64, proto string) *ConfigEntry {
		raw := "vless://" + testUUID + "@" + host + ":443#own"
		if proto == "trojan" {
			raw = "trojan://pw@" + host + ":443#own"
		}
		return &ConfigEntry{mu: new(sync.Mutex), Raw: raw, Name: "own", Host: host, Protocol: proto, ExitIP: exit,
			Status: PingOK, Delay: delay, SpeedStatus: SpeedOK, SpeedMBps: speed}
	}
	app.mu.Lock()
	app.sources = []*SourceEntry{{URL: "https://example.com/list.txt"}}
	app.entries = []*ConfigEntry{
		entry("8.8.8.1", "8.8.8.8", 90, 3, "vless"),      // US
		entry("8.8.8.2", "5.255.255.5", 10, 50, "vless"), // Russia: last
		entry("8.8.8.3", "88.198.0.1", 80, 2, "vless"),   // Germany, slow
		entry("8.8.8.4", "88.198.0.1", 90, 20, "vless"),  // Germany, fast
		entry("8.8.8.5", "88.198.0.1", 70, 2, "vless"),   // Germany, slow, nearer
		entry("8.8.8.6", "88.198.0.1", 70, 9, "trojan"),  // not in the file
		{mu: new(sync.Mutex), Raw: "vless://x@8.8.8.7:1", Status: PingFailed, Delay: -1, Protocol: "vless"},
	}
	app.mu.Unlock()

	file := filepath.Join(t.TempDir(), "out.txt")
	n, err := saveConfigsToFile([]PublishTarget{{File: file, Protocols: []string{"vless"}, Title: "  My\nlist  №1 "}}, 0)
	if err != nil || n != 5 {
		t.Fatalf("saved %d: %v", n, err)
	}
	b, _ := os.ReadFile(file)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if lines[0] != "# profile-title: My list №1" {
		t.Errorf("first line %q", lines[0])
	}
	var hosts []string
	for _, l := range lines[1:] {
		hosts = append(hosts, mustParse(t, l).Host)
	}
	if got := strings.Join(hosts, " "); got != "8.8.8.4 8.8.8.5 8.8.8.3 8.8.8.1 8.8.8.2" {
		t.Errorf("order: %s", got)
	}
	// The collector reads its own file back, title and all.
	if again, _ := extractConfigLines(string(b), "test"); len(again) != 5 {
		t.Errorf("read back %d configs", len(again))
	}
	// No title, no line; renaming off, the links as they were.
	off := false
	settingsMu.Lock()
	appSettings.RenameEnabled = &off
	settingsMu.Unlock()
	text, _, err := renderTarget(PublishTarget{File: file, Protocols: []string{"vless"}}, 10)
	if err != nil || strings.Count(text, "#own\n") != 2 || strings.HasPrefix(text, "#") {
		t.Errorf("without a title or renaming: %v\n%s", err, text)
	}
}

func TestCIDRSet(t *testing.T) {
	s := &cidrSet{}
	for _, p := range []string{"10.1.0.0/16", "10.2.3.4/32", "10.1.0.0/16", "2a01::/16"} {
		s.add(netip.MustParsePrefix(p))
	}
	for a, want := range map[string]bool{"10.1.255.1": true, "10.2.3.4": true, "10.2.3.5": false, "2a01:1::1": true, "2a02::1": false} {
		if s.contains(netip.MustParseAddr(a)) != want {
			t.Errorf("%s: want %v", a, want)
		}
	}
	if s.n != 3 {
		t.Errorf("%d ranges, want 3", s.n)
	}
}
