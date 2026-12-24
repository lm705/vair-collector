package main

// Clash / mihomo subscriptions, after Vair (vair/core/clash.go).
//
// A Clash subscription is a YAML document whose "proxies:" list describes each
// server as a mapping — no share link anywhere in it, so every line was dropped
// and the source came up empty. Each entry is turned into the share link that
// describes the same connection; from there it is an ordinary config: the
// table, dedup, the engine choice and the probe configs treat it like one that
// came as a link. The groups, rules and DNS of the document describe a Clash
// client's own routing and are not read.
//
// Vair writes the links through its edit form's serializers; the collector has
// no form, so the links are written here directly, in the shape the parsers in
// nodes.go / anytls.go read. A type the collector doesn't test (wireguard,
// socks5, http, ssh, ssr, snell, mieru, …) or an entry that doesn't
// make a config is skipped, and the console says how many of which.
//
// Field names follow mihomo's documentation (wiki.metacubex.one).

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// clashProxiesRe finds a top-level "proxies:" key.
var clashProxiesRe = regexp.MustCompile(`(?m)^proxies\s*:`)

// clashConfigsInText turns a Clash document into share links. ok is false when
// the text is not one (the caller reads it as lines); a Clash document with
// nothing usable gives ok with no links. note summarises what was skipped.
func clashConfigsInText(text string) (links []string, note string, ok bool) {
	t := strings.TrimPrefix(text, string(rune(0xFEFF)))
	// A list of links is the common case: the substring test is what it pays.
	if !strings.Contains(t, "proxies") || !clashProxiesRe.MatchString(t) {
		return nil, "", false
	}
	var doc struct {
		Proxies []map[string]interface{} `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(t), &doc); err != nil {
		return nil, "", false
	}
	skipped := map[string]int{}
	for _, p := range doc.Proxies {
		link, why := clashProxyLink(p)
		if why != "" {
			skipped[why]++
			continue
		}
		links = append(links, link)
	}
	if len(skipped) > 0 {
		note = fmt.Sprintf("%d of %d proxies read, skipped %s", len(links), len(doc.Proxies), clashSkippedSummary(skipped))
	}
	return links, note, true
}

// clashSkippedSummary is "ssr ×3, snell ×1", most frequent first.
func clashSkippedSummary(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s ×%d", k, m[k])
	}
	return strings.Join(parts, ", ")
}

// clashEntry is one proxy mapping with the fields every type shares.
type clashEntry struct {
	p      map[string]interface{}
	typ    string
	name   string
	server string
	port   int
}

// clashProxyLink is the share link for one Clash proxy, or why there is none.
func clashProxyLink(p map[string]interface{}) (link, why string) {
	e := clashEntry{
		p:      p,
		typ:    strings.ToLower(strings.TrimSpace(cStr(p["type"]))),
		name:   strings.TrimSpace(cStr(p["name"])),
		server: strings.Trim(strings.TrimSpace(cStr(p["server"])), "[]"),
		port:   cInt(p["port"]),
	}
	if e.typ == "" {
		return "", "an entry without a type"
	}
	if e.typ == "hy2" {
		e.typ = "hysteria2"
	}
	if strings.HasPrefix(e.typ, "hysteria") && e.port == 0 {
		// Port hopping alone ("ports: 20000-30000"): the first port of the range.
		e.port = firstPortOf(cStr(p["ports"]))
	}
	// Reached through another proxy of the document: tested as an ordinary server
	// it would be dialled directly, and be published as one that works by itself.
	if via := strings.TrimSpace(cStr(p["dialer-proxy"])); via != "" {
		return "", e.typ + " (goes through another proxy: dialer-proxy)"
	}
	var err error
	switch e.typ {
	case "ss":
		link, err = clashShadowsocks(e)
	case "vless", "trojan":
		link, err = clashVlessTrojan(e)
	case "vmess":
		link, err = clashVmess(e)
	case "hysteria2":
		link, err = clashHysteria2(e)
	case "hysteria":
		link, err = clashHysteria(e)
	case "tuic":
		link, err = clashTUIC(e)
	case "anytls":
		link, err = clashAnyTLS(e)
	default:
		return "", e.typ // a protocol the collector doesn't test
	}
	if err == nil {
		if e.server == "" {
			err = fmt.Errorf("no server")
		} else if e.port <= 0 || e.port > 65535 {
			err = fmt.Errorf("no port")
		} else if _, perr := parseNode(link); perr != nil {
			err = perr
		}
	}
	if err != nil {
		return "", e.typ + " (" + err.Error() + ")"
	}
	return link, ""
}

// ── link writing ──────────────────────────────────────────────────────────────

func (e clashEntry) hostPort() string {
	return net.JoinHostPort(e.server, strconv.Itoa(e.port))
}

// shareURL assembles scheme://userinfo@host:port[path]?query#name.
func (e clashEntry) shareURL(scheme string, user *url.Userinfo, path string, q url.Values) string {
	u := url.URL{Scheme: scheme, User: user, Host: e.hostPort(), Path: path, RawQuery: q.Encode()}
	return withName(u.String(), e.name)
}

func setIf(q url.Values, k, v string) {
	if v = strings.TrimSpace(v); v != "" {
		q.Set(k, v)
	}
}

// clashTLS writes the TLS / REALITY part of a VLESS / Trojan / VMess link.
// Trojan is TLS by definition; VMess has no REALITY.
func clashTLS(e clashEntry, q url.Values) (security string) {
	p := e.p
	reality := cMap(p["reality-opts"])
	switch {
	case reality != nil && e.typ != "vmess":
		security = "reality"
		setIf(q, "pbk", cStr(reality["public-key"]))
		setIf(q, "sid", cStr(reality["short-id"]))
		setIf(q, "spx", cStr(reality["spider-x"]))
	case e.typ == "trojan" || cBool(p["tls"]):
		security = "tls"
	default:
		return "none"
	}
	q.Set("security", security)
	setIf(q, "sni", firstNonEmpty(cStr(p["servername"]), cStr(p["sni"])))
	setIf(q, "alpn", strings.Join(cStrings(p["alpn"]), ","))
	setIf(q, "fp", strings.ToLower(cStr(p["client-fingerprint"])))
	if security == "tls" {
		if cBool(p["skip-cert-verify"]) {
			q.Set("allowInsecure", "1")
		}
		// mihomo's "fingerprint" is the SHA-256 of the server's certificate —
		// what a link's pcs= is.
		if fp := strings.TrimSpace(cStr(p["fingerprint"])); fp != "" && validCertPins(fp) {
			q.Set("pcs", fp)
		}
		if ech := cMap(p["ech-opts"]); ech != nil && cBool(ech["enable"]) {
			setIf(q, "ech", cStr(ech["config"]))
		}
	}
	return security
}

// clashTransport writes the transport part of a link into q. Clash's names are
// not the share link's: its "http" is the tcp "http" disguise, its "h2" the
// HTTP/2 transport.
func clashTransport(e clashEntry, q url.Values) error {
	p := e.p
	switch network := strings.ToLower(strings.TrimSpace(cStr(p["network"]))); network {
	case "", "tcp":
		q.Set("type", "tcp")
	case "ws":
		ws := cMap(p["ws-opts"])
		q.Set("type", "ws")
		if cBool(ws["v2ray-http-upgrade"]) {
			q.Set("type", "httpupgrade")
		}
		path := firstNonEmpty(cStr(ws["path"]), "/")
		// Early data the way xray reads it, off the path (?ed=N).
		if ed := cInt(ws["max-early-data"]); ed > 0 && q.Get("type") == "ws" {
			if h := cStr(ws["early-data-header-name"]); h == "" || strings.EqualFold(h, "Sec-WebSocket-Protocol") {
				sep := "?"
				if strings.Contains(path, "?") {
					sep = "&"
				}
				path += sep + "ed=" + strconv.Itoa(ed)
			}
		}
		q.Set("path", path)
		setIf(q, "host", clashHeader(ws["headers"], "Host"))
	case "h2":
		h2 := cMap(p["h2-opts"])
		q.Set("type", "http")
		setIf(q, "path", cStr(h2["path"]))
		setIf(q, "host", strings.Join(cStrings(h2["host"]), ","))
	case "http":
		hp := cMap(p["http-opts"])
		q.Set("type", "tcp")
		q.Set("headerType", "http")
		if paths := cStrings(hp["path"]); len(paths) > 0 {
			q.Set("path", paths[0])
		}
		setIf(q, "host", clashHeader(hp["headers"], "Host"))
	case "grpc":
		g := cMap(p["grpc-opts"])
		q.Set("type", "grpc")
		setIf(q, "serviceName", cStr(g["grpc-service-name"]))
	case "xhttp":
		x := cMap(p["xhttp-opts"])
		q.Set("type", "xhttp")
		q.Set("path", firstNonEmpty(cStr(x["path"]), "/"))
		setIf(q, "host", cStr(x["host"]))
		setIf(q, "mode", cStr(x["mode"]))
	default:
		return fmt.Errorf("transport %q", network)
	}
	return nil
}

// clashHeader is one header's value from a headers mapping whose values are a
// string (ws-opts) or a list of them (http-opts), comma-joined.
func clashHeader(v interface{}, name string) string {
	for k, val := range cMap(v) {
		if strings.EqualFold(k, name) {
			return strings.Join(cStrings(val), ",")
		}
	}
	return ""
}

func clashVlessTrojan(e clashEntry) (string, error) {
	q := url.Values{}
	var user *url.Userinfo
	if e.typ == "vless" {
		id := strings.TrimSpace(cStr(e.p["uuid"]))
		if id == "" {
			return "", fmt.Errorf("no uuid")
		}
		user = url.User(id)
		setIf(q, "flow", cStr(e.p["flow"]))
		if enc := strings.TrimSpace(cStr(e.p["encryption"])); enc != "" && !strings.EqualFold(enc, "none") {
			q.Set("encryption", enc)
		} else {
			q.Set("encryption", "none")
		}
	} else {
		pw := cStr(e.p["password"])
		if pw == "" {
			return "", fmt.Errorf("no password")
		}
		user = url.User(pw)
	}
	clashTLS(e, q)
	if err := clashTransport(e, q); err != nil {
		return "", err
	}
	return e.shareURL(e.typ, user, "", q), nil
}

// clashVmess writes the base64-JSON vmess link, the form every client reads.
func clashVmess(e clashEntry) (string, error) {
	id := strings.TrimSpace(cStr(e.p["uuid"]))
	if id == "" {
		return "", fmt.Errorf("no uuid")
	}
	q := url.Values{}
	sec := clashTLS(e, q)
	if err := clashTransport(e, q); err != nil {
		return "", err
	}
	j := map[string]interface{}{
		"v": "2", "ps": e.name, "add": e.server, "port": strconv.Itoa(e.port),
		"id": id, "aid": strconv.Itoa(cInt(e.p["alterId"])),
		"scy": firstNonEmpty(strings.ToLower(strings.TrimSpace(cStr(e.p["cipher"]))), "auto"),
		"net": q.Get("type"), "host": q.Get("host"), "path": q.Get("path"),
		"tls": "", "sni": q.Get("sni"), "alpn": q.Get("alpn"), "fp": q.Get("fp"),
	}
	if sec == "tls" {
		j["tls"] = "tls"
		if q.Get("allowInsecure") == "1" {
			j["insecure"] = "1"
		}
		if pcs := q.Get("pcs"); pcs != "" {
			j["pcs"] = pcs
		}
	}
	// "type" means the raw disguise, the xhttp mode; for gRPC "path" is the
	// service name (nodes.go reads it back the same way).
	switch q.Get("type") {
	case "tcp":
		j["type"] = firstNonEmpty(q.Get("headerType"), "none")
	case "xhttp":
		j["type"] = q.Get("mode")
	case "grpc":
		j["path"] = q.Get("serviceName")
	case "http":
		j["net"] = "h2"
	}
	b, err := json.Marshal(j)
	if err != nil {
		return "", err
	}
	return "vmess://" + base64.StdEncoding.EncodeToString(b), nil
}

func clashShadowsocks(e clashEntry) (string, error) {
	method := strings.ToLower(strings.TrimSpace(cStr(e.p["cipher"])))
	if method == "" {
		return "", fmt.Errorf("no cipher")
	}
	user := base64.RawURLEncoding.EncodeToString([]byte(method + ":" + cStr(e.p["password"])))
	s := "ss://" + user + "@" + e.hostPort()
	if plugin := clashSSPlugin(e.p); plugin != "" {
		s += "/?plugin=" + url.QueryEscape(plugin)
	}
	return withName(s, e.name), nil
}

// clashSSPlugin writes the plugin as SIP003's "name;opt=val;…".
func clashSSPlugin(p map[string]interface{}) string {
	plugin := strings.ToLower(strings.TrimSpace(cStr(p["plugin"])))
	if plugin == "" {
		return ""
	}
	opts := cMap(p["plugin-opts"])
	switch plugin {
	case "obfs", "obfs-local", "simple-obfs":
		parts := []string{"obfs-local", "obfs=" + firstNonEmpty(cStr(opts["mode"]), "http")}
		if h := cStr(opts["host"]); h != "" {
			parts = append(parts, "obfs-host="+h)
		}
		return strings.Join(parts, ";")
	case "shadow-tls":
		// The options sing-box's shadowtls outbound is built from (shadowtls.go):
		// the camouflage site, the password, the version.
		parts := []string{"shadow-tls"}
		if h := cStr(opts["host"]); h != "" {
			parts = append(parts, "host="+h)
		}
		if pw := cStr(opts["password"]); pw != "" {
			parts = append(parts, "password="+pw)
		}
		if v := cInt(opts["version"]); v > 0 {
			parts = append(parts, "version="+strconv.Itoa(v))
		}
		if fp := strings.ToLower(strings.TrimSpace(cStr(p["client-fingerprint"]))); fp != "" {
			parts = append(parts, "fp="+fp)
		}
		return strings.Join(parts, ";")
	case "v2ray-plugin":
		parts := []string{"v2ray-plugin", "mode=" + firstNonEmpty(cStr(opts["mode"]), "websocket")}
		if cBool(opts["tls"]) {
			parts = append(parts, "tls")
		}
		if h := cStr(opts["host"]); h != "" {
			parts = append(parts, "host="+h)
		}
		if pa := cStr(opts["path"]); pa != "" {
			parts = append(parts, "path="+pa)
		}
		if v, set := opts["mux"]; set && !cBool(v) {
			parts = append(parts, "mux=0")
		}
		return strings.Join(parts, ";")
	}
	// restls, kcptun, gost-plugin, jls: kept by name, so the row says which
	// plugin it needs (nodeUnsupportedReason).
	return plugin
}

func clashHysteria2(e clashEntry) (string, error) {
	pw := firstNonEmpty(cStr(e.p["password"]), cStr(e.p["auth"]))
	if pw == "" {
		return "", fmt.Errorf("no password")
	}
	q := url.Values{}
	setIf(q, "sni", cStr(e.p["sni"]))
	setIf(q, "alpn", strings.Join(cStrings(e.p["alpn"]), ","))
	if cBool(e.p["skip-cert-verify"]) {
		q.Set("insecure", "1")
	}
	if obfs := strings.ToLower(strings.TrimSpace(cStr(e.p["obfs"]))); obfs != "" {
		q.Set("obfs", obfs)
		setIf(q, "obfs-password", cStr(e.p["obfs-password"]))
	}
	setIf(q, "pinSHA256", cStr(e.p["fingerprint"]))
	if ech := cMap(e.p["ech-opts"]); ech != nil && cBool(ech["enable"]) {
		setIf(q, "ech", cStr(ech["config"]))
	}
	setIf(q, "mport", cStr(e.p["ports"]))
	setIf(q, "up", cStr(e.p["up"]))
	setIf(q, "down", cStr(e.p["down"]))
	return e.shareURL("hysteria2", url.User(pw), "", q), nil
}

// clashHysteria is Hysteria v1. A protocol other than udp is carried into the
// link, where the row says sing-box cannot run it.
func clashHysteria(e clashEntry) (string, error) {
	q := url.Values{}
	setIf(q, "auth", firstNonEmpty(cStr(e.p["auth-str"]), cStr(e.p["auth_str"]), cStr(e.p["auth"])))
	setIf(q, "peer", cStr(e.p["sni"]))
	setIf(q, "alpn", strings.Join(cStrings(e.p["alpn"]), ","))
	q.Set("upmbps", strconv.Itoa(hysteriaMbps(cStr(e.p["up"]), hysteriaDefaultUp)))
	q.Set("downmbps", strconv.Itoa(hysteriaMbps(cStr(e.p["down"]), hysteriaDefaultDown)))
	if obfs := cStr(e.p["obfs"]); obfs != "" {
		q.Set("obfs", "xplus")
		q.Set("obfsParam", obfs)
	}
	setIf(q, "mport", cStr(e.p["ports"]))
	if cBool(e.p["skip-cert-verify"]) {
		q.Set("insecure", "1")
	}
	if proto := strings.ToLower(strings.TrimSpace(cStr(e.p["protocol"]))); proto != "" && proto != "udp" {
		q.Set("protocol", proto)
	}
	return e.shareURL("hysteria", nil, "", q), nil
}

func clashTUIC(e clashEntry) (string, error) {
	if cStr(e.p["token"]) != "" && cStr(e.p["uuid"]) == "" {
		return "", fmt.Errorf("TUIC v4 (token)")
	}
	id := strings.TrimSpace(cStr(e.p["uuid"]))
	if id == "" {
		return "", fmt.Errorf("no uuid")
	}
	q := url.Values{}
	setIf(q, "sni", cStr(e.p["sni"]))
	setIf(q, "alpn", strings.Join(cStrings(e.p["alpn"]), ","))
	if cBool(e.p["skip-cert-verify"]) {
		q.Set("allow_insecure", "1")
	}
	setIf(q, "congestion_control", strings.ToLower(cStr(e.p["congestion-controller"])))
	setIf(q, "udp_relay_mode", strings.ToLower(cStr(e.p["udp-relay-mode"])))
	return e.shareURL("tuic", url.UserPassword(id, cStr(e.p["password"])), "", q), nil
}

// clashAnyTLS: mihomo's idle-session settings have no place in a link and
// sing-box's defaults stand in for them.
func clashAnyTLS(e clashEntry) (string, error) {
	pw := cStr(e.p["password"])
	if pw == "" {
		return "", fmt.Errorf("no password")
	}
	q := url.Values{}
	setIf(q, "sni", cStr(e.p["sni"]))
	setIf(q, "alpn", strings.Join(cStrings(e.p["alpn"]), ","))
	setIf(q, "fp", strings.ToLower(cStr(e.p["client-fingerprint"])))
	if cBool(e.p["skip-cert-verify"]) {
		q.Set("insecure", "1")
	}
	return e.shareURL("anytls", url.User(pw), "/", q), nil
}

// firstPortOf is the first port of a Clash port list ("20000-30000,443").
func firstPortOf(s string) int {
	s = strings.TrimSpace(s)
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	n, _ := strconv.Atoi(s[:end])
	return n
}

// ── YAML values, as a Clash document writes them ──────────────────────────────
//
// An unquoted value is whatever YAML makes of it: a password of digits is a
// number, a port may be a string, a flag may be "true".

func cStr(v interface{}) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	}
	return fmt.Sprint(v)
}

func cInt(v interface{}) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case uint64:
		return int(x)
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	}
	return 0
}

func cBool(v interface{}) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return truthy(x)
	case int:
		return x != 0
	}
	return false
}

func cMap(v interface{}) map[string]interface{} {
	m, _ := v.(map[string]interface{})
	return m
}

// cStrings reads a list of strings, or one string as a list (a comma list is
// split, the way "alpn: h2,http/1.1" is sometimes written).
func cStrings(v interface{}) []string {
	var out []string
	switch x := v.(type) {
	case []interface{}:
		for _, e := range x {
			if s := strings.TrimSpace(cStr(e)); s != "" {
				out = append(out, s)
			}
		}
	case nil:
	default:
		for _, s := range strings.Split(cStr(x), ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}
