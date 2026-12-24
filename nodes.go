package main

// nodes.go — the multi-protocol node model and the share-link parsers, ported
// from the Vair client (vair/core/protocols.go) and brought up to the link
// format that current clients (v2rayN, Hiddify, NekoBox) write. The collector
// only needs to PARSE a node and PROBE it, so the TUN / routing / system-proxy
// machinery from Vair is left out.
//
// The engine side lives next door: xray.go and singbox.go build the probe
// configs, engine.go picks the engine and runs it, dedup.go is the identity.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// ─────────────────────────────────────────────────────────────────────────────
// Node model
// ─────────────────────────────────────────────────────────────────────────────

type NodeKind string

const (
	KindVLESS     NodeKind = "vless"
	KindVMess     NodeKind = "vmess"
	KindTrojan    NodeKind = "trojan"
	KindSS        NodeKind = "ss" // includes SS2022 (distinguished by method)
	KindHysteria2 NodeKind = "hysteria2"
	KindHysteria  NodeKind = "hysteria" // v1
	KindTUIC      NodeKind = "tuic"
	KindAnyTLS    NodeKind = "anytls"
)

// Node is the engine-agnostic descriptor of a parsed proxy URL. Exactly one of
// the per-protocol pointers is non-nil. Common fields (Host/Port/Name/Network/
// Security) are lifted up for the UI table and dedup.
type Node struct {
	Kind     NodeKind
	Raw      string
	Name     string
	Host     string
	Port     int
	Network  string
	Security string

	Vless     *VlessParams
	Vmess     *VmessParams
	Trojan    *TrojanParams
	SS        *SSParams
	Hysteria2 *Hysteria2Params
	Hysteria  *HysteriaParams // v1
	TUIC      *TuicParams
	AnyTLS    *AnyTLSParams
}

// stream returns the transport/TLS parameters of a TCP-family node (VLESS,
// Trojan, VMess), nil for the others.
func (n *Node) stream() *StreamParams {
	if n == nil {
		return nil
	}
	switch {
	case n.Vless != nil:
		return &n.Vless.StreamParams
	case n.Trojan != nil:
		return &n.Trojan.StreamParams
	case n.Vmess != nil:
		return &n.Vmess.StreamParams
	}
	return nil
}

// nodeSchemes lists the URL schemes recognised as proxy nodes.
var nodeSchemes = []string{
	"vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "hysteria://", "tuic://", "anytls://",
}

// looksLikeNodeURL reports whether a (trimmed) line starts with a known scheme.
func looksLikeNodeURL(line string) bool {
	for _, s := range nodeSchemes {
		if strings.HasPrefix(line, s) {
			return true
		}
	}
	return false
}

// schemeProtocol returns the NodeKind name for a URL's scheme (for labelling
// configs that failed to parse). Empty when the scheme is unknown.
func schemeProtocol(raw string) string {
	raw = strings.TrimSpace(raw)
	switch {
	case strings.HasPrefix(raw, "vless://"):
		return string(KindVLESS)
	case strings.HasPrefix(raw, "vmess://"):
		return string(KindVMess)
	case strings.HasPrefix(raw, "trojan://"):
		return string(KindTrojan)
	case strings.HasPrefix(raw, "ss://"):
		return string(KindSS)
	case strings.HasPrefix(raw, "hysteria2://"), strings.HasPrefix(raw, "hy2://"):
		return string(KindHysteria2)
	case strings.HasPrefix(raw, "tuic://"):
		return string(KindTUIC)
	case strings.HasPrefix(raw, "anytls://"):
		return string(KindAnyTLS)
	case strings.HasPrefix(raw, "hysteria://"):
		return string(KindHysteria)
	}
	return ""
}

// parseNode reads a link of any protocol the collector tests.
func parseNode(raw string) (*Node, error) {
	n, err := parseByScheme(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	if n.Port < 1 || n.Port > 65535 {
		return nil, fmt.Errorf("port %d is out of range", n.Port)
	}
	return n, nil
}

// parseByScheme picks the protocol's parser by the link's scheme.
func parseByScheme(raw string) (*Node, error) {
	switch {
	case strings.HasPrefix(raw, "vless://"):
		p, err := parseVless(raw)
		if err != nil {
			return nil, err
		}
		return &Node{Kind: KindVLESS, Raw: raw, Name: p.Name, Host: p.Host, Port: p.Port, Network: p.Network, Security: p.Security, Vless: p}, nil
	case strings.HasPrefix(raw, "vmess://"):
		p, err := parseVmess(raw)
		if err != nil {
			return nil, err
		}
		return &Node{Kind: KindVMess, Raw: raw, Name: p.Name, Host: p.Host, Port: p.Port, Network: p.Network, Security: p.Security, Vmess: p}, nil
	case strings.HasPrefix(raw, "trojan://"):
		p, err := parseTrojan(raw)
		if err != nil {
			return nil, err
		}
		return &Node{Kind: KindTrojan, Raw: raw, Name: p.Name, Host: p.Host, Port: p.Port, Network: p.Network, Security: p.Security, Trojan: p}, nil
	case strings.HasPrefix(raw, "ss://"):
		p, err := parseShadowsocks(raw)
		if err != nil {
			return nil, err
		}
		// Security shows the cipher method — more informative than "none" for a
		// protocol that *is* its cipher choice.
		return &Node{Kind: KindSS, Raw: raw, Name: p.Name, Host: p.Host, Port: p.Port, Network: "tcp", Security: p.Method, SS: p}, nil
	case strings.HasPrefix(raw, "hysteria2://"), strings.HasPrefix(raw, "hy2://"):
		p, err := parseHysteria2(raw)
		if err != nil {
			return nil, err
		}
		return &Node{Kind: KindHysteria2, Raw: raw, Name: p.Name, Host: p.Host, Port: p.Port, Network: p.Network, Security: p.Security, Hysteria2: p}, nil
	case strings.HasPrefix(raw, "tuic://"):
		p, err := parseTuic(raw)
		if err != nil {
			return nil, err
		}
		return &Node{Kind: KindTUIC, Raw: raw, Name: p.Name, Host: p.Host, Port: p.Port, Network: p.Network, Security: p.Security, TUIC: p}, nil
	case strings.HasPrefix(raw, "anytls://"):
		p, err := parseAnyTLS(raw)
		if err != nil {
			return nil, err
		}
		return &Node{Kind: KindAnyTLS, Raw: raw, Name: p.Name, Host: p.Host, Port: p.Port, Network: p.Network, Security: p.Security, AnyTLS: p}, nil
	case strings.HasPrefix(raw, "hysteria://"):
		p, err := parseHysteria(raw)
		if err != nil {
			return nil, err
		}
		return &Node{Kind: KindHysteria, Raw: raw, Name: p.Name, Host: p.Host, Port: p.Port, Network: p.Network, Security: p.Security, Hysteria: p}, nil
	}
	return nil, fmt.Errorf("unsupported URL scheme")
}

// ─────────────────────────── shared transport / TLS ─────────────

// StreamParams is the transport and TLS part of a share link: the same query
// keys for VLESS, Trojan and the URI form of VMess (the de-facto standard that
// Xray's share-link proposal and v2rayN write). Embedded in the per-protocol
// params, so p.Network, p.SNI, … keep working.
type StreamParams struct {
	Network     string // tcp (raw), ws, grpc, xhttp (splithttp), httpupgrade, kcp, h2 (http), quic
	Security    string // none, tls, reality
	Path        string
	Host2       string // Host header / h2 host
	ServiceName string // gRPC service name
	Authority   string // gRPC :authority (authority=)
	Mode        string // gRPC gun|multi, xhttp auto|packet-up|stream-up|stream-one
	HeaderType  string // raw: none|http; mKCP: none|srtp|utp|wechat-video|dtls|wireguard|dns
	Seed        string // mKCP seed (legacy obfuscation password)
	Extra       string // xhttp extra= — a JSON object merged into xhttpSettings
	FinalMask   string // fm= — a JSON finalmask object (xray only)

	SNI         string
	ALPN        string
	Fingerprint string
	// AllowInsecure asks for the server's certificate not to be checked. xray
	// removed the switch (it refuses to start with it set), so such a config runs
	// on sing-box when sing-box can carry it — see engine.go.
	AllowInsecure bool
	// PinnedCertSHA256 (pcs=) is the SHA-256 of the server's certificate: the
	// connection is accepted from a server with exactly that certificate, signed
	// by anyone or by nobody — what xray offers instead of allowInsecure.
	// VerifyCertName (vcn=) is the name the certificate is checked against when
	// it is not the SNI.
	PinnedCertSHA256 string
	VerifyCertName   string
	ECH              string // ech= — echConfigList (base64, or "domain+DoH URL")

	PublicKey     string // REALITY pbk=
	ShortID       string // REALITY sid=
	SpiderX       string // REALITY spx=
	Mldsa65Verify string // REALITY pqv= — post-quantum ML-DSA-65 verify key
}

// truthy reads a boolean query value the way links in the wild write it.
func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// parseStreamQuery reads the transport/TLS query keys of a share link.
// defSecurity is the protocol's default when security= is absent ("none" for
// VLESS/VMess, "tls" for Trojan).
func parseStreamQuery(q url.Values, defSecurity string) StreamParams {
	get := func(k string) string { return strings.TrimSpace(q.Get(k)) }
	sp := StreamParams{
		Network:     strings.ToLower(get("type")),
		Security:    strings.ToLower(get("security")),
		Path:        q.Get("path"),
		Host2:       get("host"),
		ServiceName: q.Get("serviceName"),
		Authority:   get("authority"),
		Mode:        get("mode"),
		HeaderType:  strings.ToLower(get("headerType")),
		Seed:        q.Get("seed"),
		Extra:       get("extra"),
		FinalMask:   get("fm"),

		SNI:         get("sni"),
		ALPN:        get("alpn"),
		Fingerprint: get("fp"),
		AllowInsecure: truthy(q.Get("allowInsecure")) || truthy(q.Get("insecure")) ||
			truthy(q.Get("allow_insecure")),
		PinnedCertSHA256: get("pcs"),
		VerifyCertName:   get("vcn"),
		ECH:              strings.ReplaceAll(get("ech"), " ", "+"), // "domain+https://…", or base64: a "+" in both, never a space

		PublicKey:     get("pbk"),
		ShortID:       get("sid"),
		SpiderX:       q.Get("spx"),
		Mldsa65Verify: get("pqv"),
	}
	sp.normalize(defSecurity)
	return sp
}

// normalize fills the defaults and folds spellings that mean the same thing.
func (sp *StreamParams) normalize(defSecurity string) {
	switch sp.Network {
	case "", "raw", "none":
		// xray renamed TCP to RAW; both spellings are one transport.
		sp.Network = "tcp"
	case "websocket":
		sp.Network = "ws"
	case "splithttp":
		sp.Network = "xhttp"
	case "mkcp":
		sp.Network = "kcp"
	case "http":
		sp.Network = "h2"
	}
	switch sp.Security {
	case "":
		sp.Security = defSecurity
	case "false", "0", "off", "no":
		// Seen in feeds: "security=false" for no TLS at all.
		sp.Security = "none"
	}
	if sp.Network == "grpc" && sp.ServiceName == "" {
		// A few producers put the gRPC service name in path=.
		sp.ServiceName = strings.TrimPrefix(sp.Path, "/")
	}
}

// ─────────────────────────── VLESS ──────────────────────────────

type VlessParams struct {
	StreamParams
	Raw  string
	UUID string
	Host string
	Port int
	Name string
	Flow string
	// Encryption is VLESS Encryption (mlkem768x25519plus.…) or "none". A link
	// with real encryption may run without TLS even to a public address — and
	// only on xray: sing-box doesn't implement it.
	Encryption string
}

func parseVless(raw string) (*VlessParams, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "vless://") {
		return nil, fmt.Errorf("not a vless URL")
	}
	base, name := splitFragment(raw)
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("url.Parse: %w", err)
	}
	p := &VlessParams{Raw: raw}
	p.UUID = u.User.Username()
	if p.UUID == "" {
		return nil, fmt.Errorf("empty uuid")
	}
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
	p.StreamParams = parseStreamQuery(q, "none")
	p.Flow = strings.TrimSpace(q.Get("flow"))
	p.Encryption = strings.TrimSpace(q.Get("encryption"))
	if p.Encryption == "" {
		p.Encryption = "none"
	}
	return p, nil
}

// hasVlessEncryption reports whether the link uses VLESS Encryption.
func (p *VlessParams) hasVlessEncryption() bool {
	return p != nil && !strings.EqualFold(p.Encryption, "none") && p.Encryption != ""
}

// ─────────────────────────── Trojan ─────────────────────────────

type TrojanParams struct {
	StreamParams
	Raw      string
	Password string
	Host     string
	Port     int
	Name     string
}

func parseTrojan(raw string) (*TrojanParams, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "trojan://") {
		return nil, fmt.Errorf("not a trojan URL")
	}
	// Taken apart by hand, not by net/url: a trojan password is met with "#",
	// "?", "<", "[" and "'" in it, as in 8r<[9'l6hAO#8ZQi@host:port?…#Name,
	// and url.Parse then puts the name and the password in the wrong place.
	base, name := splitFragment(raw)
	body := base[len("trojan://"):]
	password, hostport, rawQuery, ok := splitAuthority(body)
	if !ok {
		// No port after the host, or something glued to it: the query starts
		// at the first "?", the password ends at the last "@".
		body, rawQuery, _ = strings.Cut(body, "?")
		at := strings.LastIndex(body, "@")
		if at < 0 {
			return nil, fmt.Errorf("missing '@' in trojan URL")
		}
		password, hostport = body[:at], body[at+1:]
	}
	if password == "" {
		return nil, fmt.Errorf("empty password")
	}
	if dec, err := url.PathUnescape(password); err == nil {
		password = dec
	}
	// A stray "/" (or a path) after host:port isn't meaningful for trojan.
	if slashIdx := strings.Index(hostport, "/"); slashIdx >= 0 {
		hostport = hostport[:slashIdx]
	}

	host, portStr, hpErr := net.SplitHostPort(hostport)
	if hpErr != nil {
		host = hostport
		portStr = ""
	}
	if host == "" {
		return nil, fmt.Errorf("empty host")
	}
	port := 443
	if portStr != "" {
		n, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, fmt.Errorf("bad port: %w", err)
		}
		port = n
	}

	p := &TrojanParams{Raw: raw, Password: password, Host: host, Port: port, Name: name}
	if p.Name == "" {
		p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	// Trojan defaults to TLS (its whole reason for existing).
	p.StreamParams = parseStreamQuery(parseQuery(rawQuery), "tls")
	return p, nil
}

// ─────────────────────────── VMess ──────────────────────────────

type VmessParams struct {
	StreamParams // Security here is transport security: none / tls
	Raw          string
	UUID         string
	Host         string
	Port         int
	Name         string
	AlterID      int
	Scy          string // user encryption: auto / none / aes-128-gcm / …
}

type vmessLink struct {
	V    any    `json:"v"`
	Ps   string `json:"ps"`
	Add  string `json:"add"`
	Port any    `json:"port"`
	ID   string `json:"id"`
	Aid  any    `json:"aid"`
	Scy  string `json:"scy"`
	Net  string `json:"net"`
	Type string `json:"type"`
	Host string `json:"host"`
	Path string `json:"path"`
	// TLS is `any`: some feeds write a bool (`"tls": false`) or a number instead
	// of the usual string, which would fail the whole unmarshal.
	TLS      any    `json:"tls"`
	SNI      string `json:"sni"`
	ALPN     string `json:"alpn"`
	FP       string `json:"fp"`
	Insecure any    `json:"insecure"`
	PCS      string `json:"pcs"`
	VCN      string `json:"vcn"`
}

func parseVmess(raw string) (*VmessParams, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "vmess://") {
		return nil, fmt.Errorf("not a vmess URL")
	}
	// The name after "#" is the one a rename writes: it wins over the "ps"
	// inside the JSON.
	base, frag := splitFragment(raw)
	body := strings.TrimSpace(base[len("vmess://"):])
	if p, err := tryParseVmessBase64(raw, body, frag); err == nil {
		return p, nil
	}
	return tryParseVmessStandardURI(raw, base, frag)
}

// vmessSecurity folds the transport-security spellings of a vmess link to
// none / tls (VMess has no REALITY; "xtls"/"reality" there meant TLS).
func vmessSecurity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "tls", "reality", "xtls":
		return "tls"
	}
	return "none"
}

func tryParseVmessBase64(raw, body, fragName string) (*VmessParams, error) {
	body = base64Prefix(strings.TrimSpace(body))
	var decoded []byte
	var err error
	for _, dec := range []func(string) ([]byte, error){
		base64.StdEncoding.DecodeString, base64.RawStdEncoding.DecodeString,
		base64.URLEncoding.DecodeString, base64.RawURLEncoding.DecodeString,
	} {
		if decoded, err = dec(body); err == nil {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("vmess base64: %w", err)
	}
	var l vmessLink
	// A field of another type ("ps": 123, a host written as a list) is skipped
	// and the rest is read: one such field is not a reason to lose the server.
	var mistyped *json.UnmarshalTypeError
	if err := json.Unmarshal(decoded, &l); err != nil && !errors.As(err, &mistyped) {
		return nil, fmt.Errorf("vmess json: %w", err)
	}
	if l.ID == "" || l.Add == "" {
		return nil, fmt.Errorf("vmess: missing id/add")
	}
	p := &VmessParams{
		Raw: raw, UUID: l.ID, Host: l.Add,
		Scy: strings.ToLower(strings.TrimSpace(l.Scy)),
	}
	sp := StreamParams{
		Network:          strings.ToLower(strings.TrimSpace(l.Net)),
		Security:         vmessSecurity(anyToStr(l.TLS)),
		Path:             l.Path,
		Host2:            strings.TrimSpace(l.Host),
		SNI:              strings.TrimSpace(l.SNI),
		ALPN:             strings.TrimSpace(l.ALPN),
		Fingerprint:      strings.TrimSpace(l.FP),
		AllowInsecure:    truthy(anyToBoolStr(l.Insecure)),
		PinnedCertSHA256: strings.TrimSpace(l.PCS),
		VerifyCertName:   strings.TrimSpace(l.VCN),
	}
	sp.normalize("none")
	// "type" means a different thing per transport (v2rayN's reading): the raw
	// header disguise, the mKCP header, the xhttp mode or the gRPC mode. For mKCP
	// the seed rides in "path", for gRPC "path" is the service name and "host"
	// the authority.
	typ := strings.TrimSpace(l.Type)
	switch sp.Network {
	case "tcp":
		sp.HeaderType = strings.ToLower(typ)
	case "kcp":
		sp.HeaderType = strings.ToLower(typ)
		sp.Seed, sp.Path = l.Path, ""
	case "xhttp":
		sp.Mode = typ
	case "grpc":
		sp.Mode = typ
		sp.ServiceName, sp.Path = l.Path, ""
		sp.Authority, sp.Host2 = sp.Host2, ""
	}
	p.StreamParams = sp
	if p.Scy == "" {
		p.Scy = "auto"
	}
	p.Port = anyToInt(l.Port, 443)
	p.AlterID = anyToInt(l.Aid, 0)
	if fragName != "" {
		p.Name = fragName
	} else if l.Ps != "" {
		p.Name = l.Ps
	} else {
		p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	return p, nil
}

func tryParseVmessStandardURI(raw, base, fragName string) (*VmessParams, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("vmess url.Parse: %w", err)
	}
	p := &VmessParams{Raw: raw}
	p.UUID = u.User.Username()
	if p.UUID == "" {
		return nil, fmt.Errorf("vmess: empty uuid")
	}
	p.Host = u.Hostname()
	if p.Host == "" {
		return nil, fmt.Errorf("vmess: empty host")
	}
	if port := u.Port(); port == "" {
		p.Port = 443
	} else if p.Port, err = strconv.Atoi(port); err != nil {
		return nil, fmt.Errorf("vmess bad port: %w", err)
	}
	q := parseQuery(u.RawQuery)
	sp := parseStreamQuery(q, "none")
	// A VMess URI sometimes carries `security` and sometimes `encryption` for
	// the same thing, depending on what produced it — accept either.
	sec := q.Get("security")
	if sec == "" {
		sec = q.Get("encryption")
	}
	sp.Security = vmessSecurity(sec)
	// VMess has no REALITY: whatever its link says, the stream is TLS or
	// nothing, so REALITY's keys are not read off it.
	sp.PublicKey, sp.ShortID, sp.SpiderX, sp.Mldsa65Verify = "", "", "", ""
	p.StreamParams = sp
	p.Scy = strings.ToLower(q.Get("scy"))
	if p.Scy == "" {
		p.Scy = "auto"
	}
	if aid := q.Get("aid"); aid != "" {
		if v, err := strconv.Atoi(aid); err == nil {
			p.AlterID = v
		}
	}
	if fragName != "" {
		p.Name = fragName
	} else {
		p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	return p, nil
}

func anyToInt(v any, dflt int) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return dflt
		}
		if n, err := strconv.Atoi(s); err == nil {
			return n
		}
	}
	return dflt
}

// anyToStr coerces a JSON value that should be a string but may arrive as a bool
// or number (some vmess feeds write `"tls": false`). For booleans true → "tls".
func anyToStr(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case bool:
		if x {
			return "tls"
		}
		return ""
	case float64:
		if x != 0 {
			return "tls"
		}
		return ""
	}
	return ""
}

// anyToBoolStr reads a JSON flag written as "1", 1 or true.
func anyToBoolStr(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case bool:
		if x {
			return "1"
		}
	case float64:
		if x != 0 {
			return "1"
		}
	}
	return ""
}

// ─────────────────────────── Shadowsocks ────────────────────────

type SSParams struct {
	Raw               string
	Method            string
	Password          string
	Host              string
	Port              int
	Name              string
	IsSS2022          bool
	PluginName        string
	PluginOpts        string
	UnsupportedPlugin bool
}

func parseShadowsocks(raw string) (*SSParams, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "ss://") {
		return nil, fmt.Errorf("not a ss URL")
	}
	base, name := splitFragment(raw)
	body, queryStr, _ := strings.Cut(base[len("ss://"):], "?")
	if user, server, q, ok := splitAuthority(base[len("ss://"):]); ok && user != "" {
		body, queryStr = user+"@"+server, q // a "?" in the password is not the query
	}
	body = strings.TrimSuffix(body, "/")

	p := &SSParams{Raw: raw, Name: name}

	if strings.Contains(body, "@") {
		idx := strings.LastIndex(body, "@")
		userinfo := body[:idx]
		host, port, ok := looseHostPort(body[idx+1:])
		if !ok {
			if fi := strings.IndexByte(body, '@'); fi >= 0 && fi != idx {
				if h, pt, ok2 := looseHostPort(body[fi+1:]); ok2 {
					userinfo, host, port, ok = body[:fi], h, pt, true
				}
			}
		}
		if !ok {
			return nil, fmt.Errorf("ss: bad host:port")
		}
		p.Host = host
		p.Port = port

		userDecoded := userinfo
		// A "+" stays one: it is base64's, or a Shadowsocks 2022 key's.
		if dec, err := url.PathUnescape(userinfo); err == nil {
			userDecoded = dec
		}
		if m, pw, ok := splitMethodPassword(userDecoded); ok {
			p.Method, p.Password = m, pw
		} else if m, pw, ok := splitMethodPassword(userinfo); ok {
			p.Method, p.Password = m, pw
		} else {
			decoded, err := ssDecodeBase64(userDecoded)
			if err != nil {
				return nil, fmt.Errorf("ss: userinfo neither plain nor base64: %w", err)
			}
			m, pw, ok := splitMethodPassword(decoded)
			if !ok {
				return nil, fmt.Errorf("ss: decoded userinfo missing ':' or bad method")
			}
			p.Method, p.Password = m, pw
		}
	} else {
		decoded, err := ssDecodeBase64(body)
		if err != nil {
			return nil, fmt.Errorf("ss: whole-base64 decode failed: %w", err)
		}
		at := strings.LastIndex(decoded, "@")
		if at < 0 {
			return nil, fmt.Errorf("ss: legacy form missing '@'")
		}
		userinfo := decoded[:at]
		host, port, hpOK := looseHostPort(decoded[at+1:])
		if !hpOK {
			return nil, fmt.Errorf("ss: legacy bad host:port")
		}
		m, pw, ok := splitMethodPassword(userinfo)
		if !ok {
			return nil, fmt.Errorf("ss: legacy userinfo missing ':' or bad method")
		}
		p.Method, p.Password = m, pw
		p.Host = host
		p.Port = port
	}

	if p.Host == "" {
		return nil, fmt.Errorf("ss: empty host")
	}
	if p.Method == "" {
		return nil, fmt.Errorf("ss: empty method")
	}
	p.Method = strings.ToLower(p.Method)
	p.IsSS2022 = strings.HasPrefix(p.Method, "2022-blake3-")

	// SIP002 says ';' inside the plugin value MUST be percent-encoded, but many
	// feeds don't — url.ParseQuery would reject it, so extract it by hand.
	if i := strings.Index(queryStr, "plugin="); i >= 0 {
		rest := queryStr[i+len("plugin="):]
		end := strings.Index(rest, "&")
		var rawPlugin string
		if end < 0 {
			rawPlugin = rest
		} else {
			rawPlugin = rest[:end]
		}
		if dec, err := url.QueryUnescape(rawPlugin); err == nil {
			rawPlugin = dec
		}
		if rawPlugin != "" {
			parts := strings.SplitN(rawPlugin, ";", 2)
			p.PluginName = parts[0]
			if len(parts) > 1 {
				p.PluginOpts = parts[1]
			}
			p.UnsupportedPlugin = true
		}
	}

	if p.Name == "" {
		p.Name = fmt.Sprintf("%s:%d", p.Host, p.Port)
	}
	return p, nil
}

func splitMethodPassword(s string) (method, password string, ok bool) {
	i := strings.Index(s, ":")
	if i <= 0 || i == len(s)-1 {
		return "", "", false
	}
	m := s[:i]
	for _, r := range m {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_':
		default:
			return "", "", false
		}
	}
	return m, s[i+1:], true
}

func ssDecodeBase64(s string) (string, error) {
	var (
		out []byte
		err error
	)
	for _, dec := range []func(string) ([]byte, error){
		base64.StdEncoding.DecodeString, base64.RawStdEncoding.DecodeString,
		base64.URLEncoding.DecodeString, base64.RawURLEncoding.DecodeString,
	} {
		if out, err = dec(s); err == nil {
			return string(out), nil
		}
	}
	return "", err
}

// ─────────────────────────── Hysteria2 ──────────────────────────

type Hysteria2Params struct {
	Raw          string
	Password     string
	Host         string
	Port         int
	Name         string
	SNI          string
	ALPN         string
	Insecure     bool
	ObfsType     string
	ObfsPassword string
	PinSHA256    string // certificate pin, 64 hex characters: such a link runs on xray
	ECH          string // ech=: an echConfigList in base64
	Ports        string // port hopping (mport=, ports= or the address itself): "20000-30000,443"
	UpMbps       int    // the line's speed (up=, down=): Brutal at this rate instead of BBR; 0 = not given
	DownMbps     int
	Network      string // UI: always "quic"
	Security     string // UI: always "tls"
}

func parseHysteria2(raw string) (*Hysteria2Params, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "hysteria2://") && !strings.HasPrefix(raw, "hy2://") {
		return nil, fmt.Errorf("not a hysteria2 URL")
	}
	if strings.HasPrefix(raw, "hy2://") {
		raw = "hysteria2://" + strings.TrimPrefix(raw, "hy2://")
	}
	base, name := splitFragment(raw)
	base, hop := splitMultiPort(base)
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("url.Parse: %w", err)
	}
	p := &Hysteria2Params{Raw: raw, Network: "quic", Security: "tls"}
	if u.User != nil {
		if pw, has := u.User.Password(); has && pw != "" {
			p.Password = u.User.Username() + ":" + pw
		} else {
			p.Password = u.User.Username()
		}
	}
	if p.Password == "" {
		return nil, fmt.Errorf("empty auth/password")
	}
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
	p.SNI = firstNonEmpty(get("sni"), get("peer"))
	p.ALPN = get("alpn")
	p.Insecure = truthy(get("insecure")) || truthy(get("allowInsecure"))
	p.ObfsType = strings.ToLower(get("obfs"))
	p.ObfsPassword = firstNonEmpty(q.Get("obfs-password"), q.Get("obfsParam"))
	p.PinSHA256 = normPin(get("pinSHA256"))
	p.ECH = strings.ReplaceAll(get("ech"), " ", "+")
	p.UpMbps = hysteriaMbps(firstNonEmpty(get("up"), get("upmbps")), 0)
	p.DownMbps = hysteriaMbps(firstNonEmpty(get("down"), get("downmbps")), 0)
	p.Ports = firstNonEmpty(get("mport"), get("ports"), hop)
	return p, nil
}

// splitMultiPort takes port hopping out of the address, where Hysteria's own
// link scheme writes it (host:443,20000-30000): the link with the first port
// alone, and the whole list. A link with one port is returned as it is.
func splitMultiPort(base string) (single, ports string) {
	start := strings.Index(base, "://") + len("://")
	end := len(base)
	if i := strings.IndexAny(base[start:], "/?"); i >= 0 {
		end = start + i
	}
	colon := strings.LastIndexByte(base[start:end], ':')
	if colon < 0 {
		return base, ""
	}
	colon += start
	ports = base[colon+1 : end]
	i := strings.IndexAny(ports, ",-")
	if i <= 0 || strings.Trim(ports, "0123456789,-") != "" {
		return base, ""
	}
	return base[:colon+1] + ports[:i] + base[end:], ports
}

// ─────────────────────────── TUIC ───────────────────────────────

type TuicParams struct {
	Raw               string
	UUID              string
	Password          string
	Host              string
	Port              int
	Name              string
	SNI               string
	ALPN              string
	Insecure          bool
	CongestionControl string
	UDPRelayMode      string
	Network           string // UI: always "quic"
	Security          string // UI: always "tls"
}

func parseTuic(raw string) (*TuicParams, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "tuic://") {
		return nil, fmt.Errorf("not a tuic URL")
	}
	base, name := splitFragment(raw)
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("url.Parse: %w", err)
	}
	p := &TuicParams{Raw: raw, Network: "quic", Security: "tls"}
	if u.User != nil {
		p.UUID = u.User.Username()
		if pw, has := u.User.Password(); has {
			p.Password = pw
		}
	}
	if p.UUID == "" {
		return nil, fmt.Errorf("empty uuid")
	}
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
	p.SNI = get("sni")
	p.ALPN = get("alpn")
	p.Insecure = truthy(get("allow_insecure")) || truthy(get("insecure")) || truthy(get("allowInsecure"))
	p.CongestionControl = strings.ToLower(firstNonEmpty(get("congestion_control"), get("congestion")))
	p.UDPRelayMode = strings.ToLower(get("udp_relay_mode"))
	return p, nil
}

// ─────────────────────────── shared helpers ─────────────────────

// looseHostPort parses "host:port" tolerating trailing junk after the port.
func looseHostPort(s string) (host string, port int, ok bool) {
	s = strings.TrimSpace(s)
	h, portStr, err := net.SplitHostPort(s)
	if err != nil {
		i := strings.LastIndexByte(s, ':')
		if i < 0 {
			return "", 0, false
		}
		h, portStr = s[:i], s[i+1:]
	}
	j := 0
	for j < len(portStr) && portStr[j] >= '0' && portStr[j] <= '9' {
		j++
	}
	if j == 0 {
		return "", 0, false
	}
	p, _ := strconv.Atoi(portStr[:j])
	h = strings.TrimSpace(strings.Trim(h, "[]"))
	if h == "" || p <= 0 || p > 65535 {
		return "", 0, false
	}
	return h, p, true
}

// base64Prefix returns the leading run of base64 characters (plus trailing
// padding), dropping any junk glued after the payload.
func base64Prefix(s string) string {
	i := 0
	for i < len(s) {
		c := s[i]
		if c == '=' {
			for i < len(s) && s[i] == '=' {
				i++
			}
			break
		}
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '+' || c == '/' || c == '-' || c == '_' {
			i++
			continue
		}
		break
	}
	return s[:i]
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// splitALPN turns "h3,h2" into a trimmed, empty-filtered slice (nil if blank).
func splitALPN(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// firstHost is the first name of a comma-separated host= list.
func firstHost(s string) string {
	if i := strings.IndexByte(s, ','); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// jsonObject parses s as a JSON object; nil when it isn't one.
func jsonObject(s string) map[string]interface{} {
	s = strings.TrimSpace(s)
	if s == "" || s[0] != '{' {
		return nil
	}
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return nil
	}
	return m
}
