package main

// engine.go — which engine runs a node, why, and running it.
//
// xray carries the TCP family and sing-box the QUIC family, as before. Since
// xray 26 a share link xray would refuse goes to sing-box when sing-box can
// carry it (see xray.go for the list); a link that only asks for the
// certificate check to be skipped goes there when sing-box is available, and
// otherwise runs on xray with the certificate checked.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	engineXray    = "xray"
	engineSingbox = "singbox"
)

// ─────────────────────────────────────────────────────────────────────────────
// What xray refuses
// ─────────────────────────────────────────────────────────────────────────────

// publicAddress mirrors what xray lets through without TLS: a private,
// loopback or link-local IP is not public. Every name counts as public except
// localhost — xray resolves nothing here, and a name it would have allowed only
// costs a sing-box run.
func publicAddress(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]")), ".")
	if h == "" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
	}
	return h != "localhost" && !strings.HasSuffix(h, ".localhost")
}

// streamEncrypted: the stream securities xray counts as encryption.
func streamEncrypted(security string) bool {
	return security == "tls" || security == "reality"
}

// xrayRefusal returns why the installed-generation xray won't start a node as
// its link describes it, "" when it will.
func xrayRefusal(n *Node) string {
	if n == nil {
		return ""
	}
	switch n.Kind {
	case KindHysteria2:
		if n.Hysteria2 != nil && n.Hysteria2.PinSHA256 != "" {
			return "" // xray is the one that checks the pin
		}
		return "xray is not used for hysteria2"
	case KindHysteria, KindTUIC, KindAnyTLS:
		return "xray doesn't carry " + string(n.Kind)
	case KindSS:
		p := n.SS
		if p.PluginName != "" {
			return "xray can't run the Shadowsocks plugin " + p.PluginName
		}
		if !xraySSMethods[p.Method] {
			return "xray no longer supports the Shadowsocks cipher " + p.Method
		}
		return ""
	}
	sp := n.stream()
	if sp == nil {
		return ""
	}
	switch sp.Network {
	case "h2":
		return "xray removed the HTTP/2 transport"
	case "quic":
		return "xray removed the QUIC transport"
	}
	if sp.Security == "xtls" {
		return "xray removed legacy XTLS"
	}
	switch n.Kind {
	case KindVLESS:
		if !streamEncrypted(sp.Security) && !n.Vless.hasVlessEncryption() && publicAddress(n.Host) {
			return "xray no longer connects VLESS without TLS to a public address"
		}
	case KindTrojan:
		if !streamEncrypted(sp.Security) && publicAddress(n.Host) {
			return "xray no longer connects Trojan without TLS to a public address"
		}
	}
	return ""
}

// needsSingbox reports whether a protocol is sing-box's alone.
func needsSingbox(k NodeKind) bool {
	switch k {
	case KindHysteria2, KindHysteria, KindTUIC, KindAnyTLS:
		return true
	}
	return false
}

// skipsCertCheck reports whether a node asks for its server's certificate not
// to be checked and gives nothing to check it against instead — the
// allowInsecure xray removed.
func skipsCertCheck(n *Node) bool {
	sp := n.stream()
	return sp != nil && sp.Security == "tls" && sp.AllowInsecure &&
		sp.PinnedCertSHA256 == "" && sp.VerifyCertName == ""
}

// validCertPins accepts what xray takes for pinnedPeerCertSha256: one or more
// SHA-256 hashes in hexadecimal, comma-separated, with or without colons
// between the bytes. Base64 — which some panels write — xray refuses.
func validCertPins(s string) bool {
	parts := strings.Split(s, ",")
	for _, p := range parts {
		h := strings.ReplaceAll(strings.TrimSpace(p), ":", "")
		if len(h) != 64 {
			return false
		}
		for _, c := range h {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
	}
	return len(parts) > 0
}

// validECHConfig reports whether s is an echConfigList in base64, the only form
// of ech= Hysteria2's links have.
func validECHConfig(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) > 2 && int(b[0])<<8|int(b[1]) == len(b)-2
}

// engineDecision picks the engine for a node and, when sing-box was chosen for
// a protocol xray otherwise carries, says why.
func engineDecision(n *Node) (engine, why string) {
	if n == nil {
		return engineXray, ""
	}
	if r := xrayRefusal(n); r != "" {
		if singboxOutboundForNode(n) != nil {
			return engineSingbox, r
		}
		return engineXray, r // nodeUnsupportedReason reports it
	}
	if skipsCertCheck(n) && singboxOutboundForNode(n) != nil && currentSingboxBin() != "" {
		return engineSingbox, "the link turns the certificate check off (allowInsecure), which xray no longer allows"
	}
	return engineXray, ""
}

func engineForNode(n *Node) string {
	e, _ := engineDecision(n)
	return e
}

// nodeUnsupportedReason returns a non-empty reason when a node can't be tested
// by either engine, so the row fails fast with a clear message instead of an
// engine's config-parser error. Empty = usable.
func nodeUnsupportedReason(n *Node) string {
	if n == nil {
		return ""
	}
	if n.Kind == KindSS && n.SS != nil && n.SS.UnsupportedPlugin && !ssPluginSupportedBySingbox(n.SS.PluginName) {
		if n.SS.PluginName != "" {
			return "ss plugin not supported: " + n.SS.PluginName
		}
		return "ss plugin not supported"
	}
	if n.Hysteria != nil && n.Hysteria.Protocol != "udp" {
		return hysteriaProtocolUnsupported
	}
	if sp := n.stream(); sp != nil && sp.PinnedCertSHA256 != "" && !validCertPins(sp.PinnedCertSHA256) {
		return "pcs= is not a certificate's SHA-256 (expected 64 hex characters)"
	}
	if p := n.Hysteria2; p != nil {
		if p.PinSHA256 != "" && !validCertPins(p.PinSHA256) {
			return "pinSHA256= is not a certificate's SHA-256 (expected 64 hex characters)"
		}
		if p.ECH != "" && !validECHConfig(p.ECH) {
			return "ech= is not an ECH configuration (expected base64)"
		}
	}
	if r := xrayRefusal(n); r != "" && singboxOutboundForNode(n) == nil {
		return r + ", and sing-box can't run this config either"
	}
	return ""
}

// ─────────────────────────────────────────────────────────────────────────────
// Engine versions
// ─────────────────────────────────────────────────────────────────────────────

// The versions the configs here are written and tested for — the ones
// download-engines.ps1 pins.
const (
	testedXrayVersion    = "26.12.22"
	testedSingboxVersion = "1.14.11"
)

var (
	xrayVersionRe    = regexp.MustCompile(`Xray\s+v?(\d+\.\d+\.\d+)`)
	singboxVersionRe = regexp.MustCompile(`sing-box\s+version\s+v?(\d+\.\d+\.\d+[^\s]*)`)
)

// versionCache keeps one `version` answer per binary path and modification
// time, so the settings page can show it without spawning the engine each time.
var versionCache = struct {
	sync.Mutex
	m map[string]cachedVersion
}{m: map[string]cachedVersion{}}

type cachedVersion struct {
	mod     time.Time
	version string
}

// engineVersion runs `<bin> version` and returns the engine's version ("" when
// it can't be read).
func engineVersion(kind, bin string) string {
	bin = strings.TrimSpace(bin)
	if bin == "" {
		return ""
	}
	path := bin
	if p, err := exec.LookPath(bin); err == nil {
		path = p
	}
	st, err := os.Stat(path)
	if err != nil {
		return ""
	}
	key := kind + "|" + path
	versionCache.Lock()
	c, ok := versionCache.m[key]
	versionCache.Unlock()
	if ok && c.mod.Equal(st.ModTime()) {
		return c.version
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "version")
	hideProcessAttr(cmd)
	out, _ := cmd.CombinedOutput()
	re := xrayVersionRe
	if kind == engineSingbox {
		re = singboxVersionRe
	}
	v := ""
	if m := re.FindStringSubmatch(string(out)); m != nil {
		v = m[1]
	}
	versionCache.Lock()
	versionCache.m[key] = cachedVersion{mod: st.ModTime(), version: v}
	versionCache.Unlock()
	return v
}

// versionOlder reports whether dotted version a is older than b (pre-release
// suffixes ignored).
func versionOlder(a, b string) bool {
	num := func(s string) []int {
		if i := strings.IndexAny(s, "-+ "); i >= 0 {
			s = s[:i]
		}
		var out []int
		for _, p := range strings.Split(s, ".") {
			n := 0
			fmt.Sscanf(p, "%d", &n)
			out = append(out, n)
		}
		return out
	}
	x, y := num(a), num(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		var xi, yi int
		if i < len(x) {
			xi = x[i]
		}
		if i < len(y) {
			yi = y[i]
		}
		if xi != yi {
			return xi < yi
		}
	}
	return false
}

// engineVersionNote is a warning for an engine older than the one the configs
// are written for ("" when it is current or unknown).
func engineVersionNote(kind, version string) string {
	tested := testedXrayVersion
	if kind == engineSingbox {
		tested = testedSingboxVersion
	}
	if version == "" || !versionOlder(version, tested) {
		return ""
	}
	return fmt.Sprintf("older than %s, which the test configs are written for — update it (download-engines.ps1)", tested)
}

// ─────────────────────────────────────────────────────────────────────────────
// Engine launch
// ─────────────────────────────────────────────────────────────────────────────

const singboxStartupTimeout = 10 * time.Second

// withEngine picks the engine for the node, launches it with a probe config
// and, once its HTTP proxy port answers, runs use against it. ttl is how long
// the engine lives at the most, and use's context with it; ctx ends all of it at
// once.
func withEngine(ctx context.Context, n *Node, ttl time.Duration, use func(ctx context.Context, tr *http.Transport) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	httpPort, err := findFreePort()
	if err != nil {
		return err
	}
	engine, why := engineDecision(n)
	var bin string
	var cfg map[string]interface{}
	if engine == engineSingbox {
		bin = currentSingboxBin()
		if bin == "" {
			if why != "" && !needsSingbox(n.Kind) {
				return fmt.Errorf("needs sing-box (%s) — set its location in Auto Run → Engines", why)
			}
			return fmt.Errorf("%s needs sing-box — set its location in Auto Run → Engines", n.Kind)
		}
		cfg = buildSingboxTestConfig(n, httpPort)
	} else {
		bin = currentXrayBin()
		if bin == "" {
			return fmt.Errorf("xray not configured — set its location in Auto Run → Engines")
		}
		cfg = buildXrayTestConfig(n, httpPort)
	}
	if cfg == nil {
		if why != "" {
			return fmt.Errorf("%s", why)
		}
		return fmt.Errorf("unsupported protocol %s", n.Kind)
	}
	return runEngine(ctx, engine, bin, cfg, httpPort, ttl, use)
}

// runEngine launches an engine, waits for the HTTP proxy on httpPort, runs use,
// then kills it. The config goes in through stdin: it holds the server's
// address and password, and a file of it would stay in the temporary folder
// whenever the collector is closed in the middle of a test.
func runEngine(ctx context.Context, engine, bin string, cfg map[string]interface{}, httpPort int, ttl time.Duration, use func(ctx context.Context, tr *http.Transport) error) error {
	config, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	args, startup := []string{"run", "-c", "stdin:"}, xrayStartupTimeout
	if engine == engineSingbox {
		args, startup = []string{"run", "--disable-color", "-c", "stdin"}, singboxStartupTimeout
	}
	life, cancel := context.WithTimeout(ctx, ttl)
	defer cancel()
	cmd := exec.CommandContext(life, bin, args...)
	cmd.Stdin = bytes.NewReader(config)
	// Capture BOTH streams: xray prints "Failed to start: …" on stdout, sing-box
	// its FATAL line on stderr. Either way, if the engine rejects a config and
	// exits, we report WHY instead of a bare "exited before port opened".
	out := &limitedWriter{max: 8192}
	cmd.Stdout, cmd.Stderr = out, out
	hideProcessAttr(cmd)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("%s start: %w", engineLabel(engine), err)
	}
	trackProc(cmd.Process)
	gone := make(chan error, 1)
	go func() { gone <- cmd.Wait() }()
	exited := false
	defer func() {
		cmd.Process.Kill()
		if !exited {
			select {
			case <-gone:
			case <-time.After(2 * time.Second):
			}
		}
		untrackProc(cmd.Process)
	}()

	listening := make(chan bool, 1)
	go func() { listening <- waitForPort(life, httpPort, startup) }()
	select {
	case <-gone: // cmd.Wait has returned, so the output is all in
		exited = true
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if reason := engineFailure(out.String()); reason != "" {
			return fmt.Errorf("%s: %s", engineLabel(engine), reason)
		}
		return fmt.Errorf("%s exited before its port opened", engineLabel(engine))
	case up := <-listening:
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !up {
			return fmt.Errorf("%s: port not ready after %s", engineLabel(engine), startup)
		}
	}
	tr := makeTransport(httpPort)
	defer tr.CloseIdleConnections()
	return use(life, tr)
}

func engineLabel(engine string) string {
	if engine == engineSingbox {
		return "sing-box"
	}
	return "xray"
}

// limitedWriter caps how much it buffers (engines can be chatty on failure).
// Safe for the two copier goroutines exec starts for stdout and stderr.
type limitedWriter struct {
	mu  sync.Mutex
	buf strings.Builder
	max int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if room := l.max - l.buf.Len(); room > 0 {
		if room > len(p) {
			room = len(p)
		}
		l.buf.Write(p[:room])
	}
	return len(p), nil // pretend full write so the pipe copier never blocks
}

func (l *limitedWriter) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

var (
	ansiRe      = regexp.MustCompile("\x1b\\[[0-9;]*[A-Za-z]")
	logPrefixRe = regexp.MustCompile(`^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d(\.\d+)?\s+)?(\[\w+\]\s+)?`)
)

// engineFailure turns an engine's startup output into the one line that says
// why it stopped: the last "Failed to start" / FATAL line, cut down to its last
// cause, with the removed-feature messages put in plain words.
func engineFailure(s string) string {
	s = ansiRe.ReplaceAllString(strings.ReplaceAll(s, "\r", ""), "")
	lines := strings.Split(s, "\n")
	pick := ""
	for i := len(lines) - 1; i >= 0; i-- {
		t := strings.TrimSpace(lines[i])
		if t == "" {
			continue
		}
		if pick == "" {
			pick = t
		}
		if strings.Contains(t, "Failed to start") || strings.Contains(t, "FATAL") {
			pick = t
			break
		}
	}
	if pick == "" {
		return ""
	}
	if strings.Contains(pick, `"allowInsecure" has been removed`) {
		return "allowInsecure was removed from xray — the server's certificate must be pinned (pcs=)"
	}
	// xray chains causes with " > ": the last one is the reason.
	if i := strings.LastIndex(pick, " > "); i >= 0 {
		pick = pick[i+3:]
	}
	pick = strings.TrimPrefix(pick, "FATAL")
	pick = logPrefixRe.ReplaceAllString(strings.TrimSpace(pick), "")
	// Drop the package prefix ("infra/conf: ", "common/errors: ").
	if i := strings.Index(pick, ": "); i > 0 && !strings.Contains(pick[:i], " ") && strings.Contains(pick[:i], "/") {
		pick = pick[i+2:]
	}
	return cut(pick, 200)
}
