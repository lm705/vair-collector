package main

// After Vair's hysteria1_test.go, shadowtls_test.go and outbounds_test.go: what
// sing-box alone runs, and what it has to be told differently from xray. The
// pings through local servers are in TestEndToEnd (nodes_test.go).

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"reflect"
	"strconv"
	"testing"
)

func toJSON(v interface{}) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// The link of v1.hysteria.network/docs/uri-scheme/, read as it defines it.
func TestHysteriaV1Links(t *testing.T) {
	n := mustParse(t, "hysteria://1.2.3.4:36712?protocol=udp&auth=123456&peer=sni.example.com&insecure=1&upmbps=100&downmbps=200&alpn=hysteria&obfs=xplus&obfsParam=ob#Hy%201")
	p := n.Hysteria
	if n.Kind != KindHysteria || p == nil {
		t.Fatalf("kind %s", n.Kind)
	}
	if p.Auth != "123456" || p.SNI != "sni.example.com" || !p.Insecure || p.UpMbps != 100 || p.DownMbps != 200 ||
		p.ALPN != "hysteria" || p.Obfs != "ob" || p.Protocol != "udp" || p.Port != 36712 || n.Name != "Hy 1" {
		t.Errorf("parsed: %+v name %q", p, n.Name)
	}
	if engineForNode(n) != engineSingbox || nodeUnsupportedReason(n) != "" {
		t.Errorf("engine %s, reason %q", engineForNode(n), nodeUnsupportedReason(n))
	}
	// What others write: the auth in the userinfo, sni=, a port-hopping range,
	// and no speeds at all (the defaults stand in).
	p = mustParse(t, "hysteria://secret@h.example.com:443?sni=a.example.com&mport=20000-30000,443").Hysteria
	if p.Auth != "secret" || p.SNI != "a.example.com" || p.UpMbps != hysteriaDefaultUp || p.DownMbps != hysteriaDefaultDown || p.Ports != "20000-30000,443" {
		t.Errorf("variants: %+v", p)
	}
	// sing-box has udp only.
	n = mustParse(t, "hysteria://1.2.3.4:443?protocol=faketcp&upmbps=10&downmbps=50")
	if r := nodeUnsupportedReason(n); r != hysteriaProtocolUnsupported || singboxOutboundForNode(n) != nil {
		t.Errorf("faketcp: reason %q", r)
	}
	if n := mustParse(t, "hysteria2://pw@1.2.3.4:443"); n.Kind != KindHysteria2 {
		t.Errorf("hysteria2 link read as %s", n.Kind)
	}
}

func TestHysteriaOutbounds(t *testing.T) {
	out := singboxOutboundForNode(mustParse(t, "hysteria://1.2.3.4:443?auth=a&peer=s.example.com&upmbps=30&downmbps=200&obfs=xplus&obfsParam=ob&mport=20000-30000,443"))
	want := `{"auth_str":"a","down_mbps":200,"obfs":"ob","server":"1.2.3.4","server_port":443,"server_ports":["20000:30000","443:443"],"tag":"proxy","tls":{"alpn":["hysteria"],"enabled":true,"server_name":"s.example.com"},"type":"hysteria","up_mbps":30}`
	if got := toJSON(out); got != want {
		t.Errorf("outbound:\n  got  %s\n  want %s", got, want)
	}
	// Hysteria2's port hopping and speed reach the engine.
	out = singboxOutboundForNode(mustParse(t, "hysteria2://pw@1.2.3.4:443?sni=a.example.com&mport=443-450&upmbps=20&down=100+Mbps"))
	if toJSON(out["server_ports"]) != `["443:450"]` || out["up_mbps"] != 20 || out["down_mbps"] != 100 {
		t.Errorf("hysteria2: %s", toJSON(out))
	}
	if out = singboxOutboundForNode(mustParse(t, "hysteria2://pw@1.2.3.4:443")); out["up_mbps"] != nil || out["down_mbps"] != nil || out["server_ports"] != nil {
		t.Errorf("hysteria2 without them: %s", toJSON(out))
	}
	for in, want := range map[string]string{
		"20000-30000,443": `["20000:30000","443:443"]`, "443:450": `["443:450"]`, "x,10-5,70000": "null", "": "null",
	} {
		if got := toJSON(singboxServerPorts(in)); got != want {
			t.Errorf("singboxServerPorts(%q) = %s, want %s", in, got, want)
		}
	}
	for in, want := range map[string]int{"": 7, "100": 100, "100 Mbps": 100, "1 Gbps": 1000, "500 kbps": 1, "x": 7} {
		if got := hysteriaMbps(in, 7); got != want {
			t.Errorf("hysteriaMbps(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestHysteriaDedup(t *testing.T) {
	a := "hysteria://1.2.3.4:443?auth=a&peer=s.example.com&upmbps=30&downmbps=200#one"
	if canonicalKey(a) != canonicalKey("hysteria://1.2.3.4:443?downmbps=200&upmbps=30&peer=S.example.com&auth=a#two") {
		t.Error("the same server written two ways is two configs")
	}
	for _, c := range [][2]string{
		{a, "hysteria://1.2.3.4:443?auth=b&peer=s.example.com&upmbps=30&downmbps=200"},
		{"hysteria2://pw@1.2.3.4:443", "hysteria2://pw@1.2.3.4:443?mport=443-450"},
		{"hysteria2://pw@1.2.3.4:443", "hysteria2://pw@1.2.3.4:443?up=20"},
	} {
		if canonicalKey(c[0]) == canonicalKey(c[1]) {
			t.Errorf("should be two configs:\n  %s\n  %s", c[0], c[1])
		}
	}
}

func shadowTLSLink(port int, opts string) string {
	user := base64.RawURLEncoding.EncodeToString([]byte("2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA=="))
	return "ss://" + user + "@127.0.0.1:" + strconv.Itoa(port) + "/?plugin=" + url.QueryEscape(opts) + "#stls"
}

func TestShadowTLSConfig(t *testing.T) {
	n := mustParse(t, shadowTLSLink(443, "shadow-tls;host=cloud.example.com;password=stpw;version=3;fp=firefox"))
	if engineForNode(n) != engineSingbox || nodeUnsupportedReason(n) != "" {
		t.Fatalf("engine %s, reason %q", engineForNode(n), nodeUnsupportedReason(n))
	}
	outs := buildSingboxTestConfig(n, 1080)["outbounds"].([]interface{})
	if len(outs) != 3 {
		t.Fatalf("the config has %d outbounds, want proxy + direct + shadowtls", len(outs))
	}
	if out := outs[0].(map[string]interface{}); out["detour"] != shadowTLSTag || out["plugin"] != nil {
		t.Errorf("shadowsocks outbound: %s", toJSON(out))
	}
	want := `{"password":"stpw","server":"127.0.0.1","server_port":443,"tag":"proxy-shadowtls","tls":{"enabled":true,"server_name":"cloud.example.com","utls":{"enabled":true,"fingerprint":"firefox"}},"type":"shadowtls","version":3}`
	if got := toJSON(outs[2]); got != want {
		t.Errorf("companion:\n  got  %s\n  want %s", got, want)
	}
	// Version left out: 2, as mihomo's example; no password: nothing to run.
	if o, ok := parseShadowTLSOpts("host=a.com;password=p"); !ok || o.Version != 2 {
		t.Errorf("default version: %+v", o)
	}
	if nodeUnsupportedReason(mustParse(t, shadowTLSLink(443, "shadow-tls;host=a.com"))) == "" {
		t.Error("shadow-tls without a password is taken for runnable")
	}
}

// What a link says for xray and sing-box would stop on, or send to the server
// as it stands.
func TestSingboxLeavesOutWhatItHasNot(t *testing.T) {
	up := singboxOutboundForNode(mustParse(t, "vless://"+testUUID+"@192.0.2.1:443?type=httpupgrade&security=tls&sni=a.com&path=%2Fup%3Fed%3D2560&host=a.com"))
	if tr := up["transport"].(map[string]interface{}); tr["path"] != "/up" {
		t.Errorf("transport %v", tr)
	}
	for scy, want := range map[string]interface{}{"aes-128-gcm": "aes-128-gcm", "none": "none", "aes-256-gcm": nil} {
		n := mustParse(t, vmessLinkOf(map[string]interface{}{"add": "192.0.2.1", "port": "443", "id": testUUID, "net": "ws", "tls": "tls", "scy": scy}))
		if got := singboxOutboundForNode(n)["security"]; got != want {
			t.Errorf("scy=%s: security %v, want %v", scy, got, want)
		}
	}
	// sing-box will not dial QUIC with uTLS, though its config check passes.
	q := singboxOutboundForNode(mustParse(t, "vless://"+testUUID+"@1.2.3.4:443?type=quic&security=tls&sni=a.com&fp=chrome"))
	if tls := q["tls"].(map[string]interface{}); tls["utls"] != nil {
		t.Errorf("quic with uTLS: %s", toJSON(tls))
	}
	// The gRPC :authority is xray's alone.
	n := mustParse(t, "vless://"+testUUID+"@1.2.3.4:443?type=grpc&serviceName=g&authority=a.com&security=tls&allowInsecure=1")
	if singboxOutboundForNode(n) != nil {
		t.Error("a gRPC link with an authority went to sing-box, which would drop it")
	}
}

// A protocol added later joins a selection of everything, and one the user has
// switched off stays off.
func TestNewProtocolsJoinTheSelection(t *testing.T) {
	six := protocolsBeforeAnyTLS
	seven := append(append([]string(nil), six...), "anytls")
	for _, c := range []struct {
		name        string
		list, known []string
		want        []string
	}{
		{"an old file with everything", six, nil, append(append([]string(nil), six...), "hysteria", "anytls")},
		{"everything, AnyTLS included", seven, nil, append(append([]string(nil), seven...), "hysteria")},
		{"a choice of some", []string{"vless"}, nil, []string{"vless"}},
		{"one switched off", six, seven, six},
		{"all of them now", allProtocols, allProtocols, allProtocols},
		{"new ones switched off", six, allProtocols, six},
		{"nothing chosen", nil, nil, nil},
	} {
		if got := adoptNewProtocols(append([]string(nil), c.list...), c.known); !reflect.DeepEqual(got, append([]string(nil), c.want...)) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
