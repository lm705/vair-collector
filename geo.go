package main

// geo.go — where a config leads: its country, anycast (a CDN in front of it),
// the RU CIDR whitelist — and the name made of it: "🇩🇪 Germany [CIDR]". What is
// published under these names is put together in publish.go.

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ─────────────────────────────────────────────────────────────────────────────
// GeoResolver is the main struct for resolving config geo data.
// ─────────────────────────────────────────────────────────────────────────────

type GeoResolver struct {
	countryDB     *MMDBReader
	asnDB         *MMDBReader
	cidrWhitelist *cidrSet
	mu            sync.RWMutex      // protects cidrWhitelist during refresh
	dnsCache      map[string]string // domain -> IP (DNS resolution cache)
	dnsMu         sync.RWMutex
}

// ─────────────────────────────────────────────────────────────────────────────
// Paths to MMDB files (looked up next to the exe)
// ─────────────────────────────────────────────────────────────────────────────

const (
	countryDBFile = "GeoLite2-Country.mmdb"
	asnDBFile     = "GeoLite2-ASN.mmdb"
	cidrWhiteURL  = "https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/cidrwhitelist.txt"
)

// ─────────────────────────────────────────────────────────────────────────────
// Anycast ASNs (Cloudflare and other large anycast CDNs)
// ─────────────────────────────────────────────────────────────────────────────

var anycastASNs = map[uint64]bool{
	13335:  true, // Cloudflare
	209242: true, // Cloudflare (additional)
}

// Cloudflare CIDRs as a fallback (when the ASN DB is not loaded)
var cloudflareCIDRs = &cidrSet{}

func init() {
	for _, cidr := range []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
		"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
	} {
		cloudflareCIDRs.add(netip.MustParsePrefix(cidr))
	}
}

// Domain patterns that indicate the Cloudflare CDN.
// If host, sni or host2 ends with such a suffix it is Cloudflare.
var cloudflareDomainSuffixes = []string{
	".workers.dev",
	".pages.dev",
}

// isCloudflareByNames checks a config's names — the server's, the Host header's,
// the TLS one — for Cloudflare Workers and Pages.
func isCloudflareByNames(names ...string) bool {
	for _, n := range names {
		n = strings.TrimSuffix(strings.ToLower(n), ".")
		for _, suffix := range cloudflareDomainSuffixes {
			if strings.HasSuffix(n, suffix) {
				return true
			}
		}
	}
	return false
}

// ─────────────────────────────────────────────────────────────────────────────
// Initialization
// ─────────────────────────────────────────────────────────────────────────────

// NewGeoResolver creates a GeoResolver, loading the MMDB databases and CIDR whitelist.
// If a file is missing the corresponding DB stays nil (the program keeps working
// without country/ASN detection).
func NewGeoResolver() *GeoResolver {
	g := &GeoResolver{
		dnsCache: make(map[string]string),
	}
	g.LoadDatabases()
	g.loadCIDRWhitelist()
	return g
}

// LoadDatabases (re)loads the Country and ASN MMDB readers. It first tries the
// user-selected paths from settings; for any DB still unset it falls back to
// auto-detection (next to the executable, then the current directory). Called
// at startup and again whenever the user picks new database files.
func (g *GeoResolver) LoadDatabases() {
	countryPath := currentGeoCountryPath()
	asnPath := currentGeoASNPath()

	var country, asn *MMDBReader

	// 1. Explicit user-selected paths.
	if countryPath != "" {
		if db, err := OpenMMDB(countryPath); err == nil {
			country = db
			fmt.Printf("  ✅  GeoIP Country: %s\n", countryPath)
		} else {
			fmt.Printf("  ⚠️  GeoIP Country: %v\n", err)
		}
	}
	if asnPath != "" {
		if db, err := OpenMMDB(asnPath); err == nil {
			asn = db
			fmt.Printf("  ✅  GeoIP ASN:     %s\n", asnPath)
		} else {
			fmt.Printf("  ⚠️  GeoIP ASN:     %v\n", err)
		}
	}

	// 2. Auto-detect (exe dir, then CWD) for any DB not set explicitly.
	if country == nil || asn == nil {
		searchDirs := []string{"."}
		if exe, err := os.Executable(); err == nil {
			searchDirs = append([]string{filepath.Dir(exe)}, searchDirs...)
		}
		for _, dir := range searchDirs {
			if country == nil {
				if db, err := OpenMMDB(filepath.Join(dir, countryDBFile)); err == nil {
					country = db
					fmt.Printf("  ✅  GeoIP Country: %s\n", filepath.Join(dir, countryDBFile))
				}
			}
			if asn == nil {
				if db, err := OpenMMDB(filepath.Join(dir, asnDBFile)); err == nil {
					asn = db
					fmt.Printf("  ✅  GeoIP ASN:     %s\n", filepath.Join(dir, asnDBFile))
				}
			}
		}
	}

	if country == nil {
		fmt.Printf("  ⚠️  %s not found — country detection disabled\n", countryDBFile)
	}
	if asn == nil {
		fmt.Printf("  ⚠️  %s not found — anycast-by-ASN detection disabled\n", asnDBFile)
	}

	g.mu.Lock()
	g.countryDB = country
	g.asnDB = asn
	g.mu.Unlock()
}

// dbs returns the current Country/ASN readers under the lock (safe against a
// concurrent LoadDatabases reload).
func (g *GeoResolver) dbs() (country, asn *MMDBReader) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.countryDB, g.asnDB
}

// hasDB reports whether at least one MMDB reader is loaded.
func (g *GeoResolver) hasDB() bool {
	c, a := g.dbs()
	return c != nil || a != nil
}

// ─────────────────────────────────────────────────────────────────────────────
// CIDR Whitelist
// ─────────────────────────────────────────────────────────────────────────────

func (g *GeoResolver) loadCIDRWhitelist() {
	nets, err := fetchCIDRWhitelist(cidrWhiteURL)
	if err != nil {
		fmt.Printf("  ⚠️  CIDR whitelist: %v\n", err)
		return
	}
	g.mu.Lock()
	g.cidrWhitelist = nets
	g.mu.Unlock()
	fmt.Printf("  ✅  CIDR whitelist: %d entries loaded\n", nets.n)
}

// RefreshCIDRWhitelist refreshes the CIDR whitelist and clears the DNS cache.
func (g *GeoResolver) RefreshCIDRWhitelist() {
	// Clear the DNS cache — domains may change IP
	g.ClearDNSCache()

	nets, err := fetchCIDRWhitelist(cidrWhiteURL)
	if err != nil {
		return
	}
	g.mu.Lock()
	g.cidrWhitelist = nets
	g.mu.Unlock()
}

func fetchCIDRWhitelist(url string) (*cidrSet, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("fetch: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	set := &cidrSet{}
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		// A range (1.2.3.0/24) or a single address (1.2.3.4)
		if p, err := netip.ParsePrefix(line); err == nil {
			set.add(p)
		} else if a, err := netip.ParseAddr(line); err == nil {
			set.add(netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return set, scanner.Err()
}

// cidrSet answers "is this address in one of these ranges" by the ranges'
// lengths: the whitelist has 30 000 of them, and going through the list for
// every config took longer than all the rest of renaming.
type cidrSet struct {
	byBits map[int]map[netip.Prefix]bool
	n      int
}

func (c *cidrSet) add(p netip.Prefix) {
	p = p.Masked()
	if c.byBits == nil {
		c.byBits = map[int]map[netip.Prefix]bool{}
	}
	if c.byBits[p.Bits()] == nil {
		c.byBits[p.Bits()] = map[netip.Prefix]bool{}
	}
	if !c.byBits[p.Bits()][p] {
		c.byBits[p.Bits()][p] = true
		c.n++
	}
}

func (c *cidrSet) contains(a netip.Addr) bool {
	if c == nil {
		return false
	}
	for bits, set := range c.byBits {
		if p, err := a.Prefix(bits); err == nil && set[p] {
			return true
		}
	}
	return false
}

// ─────────────────────────────────────────────────────────────────────────────
// Geo data resolution
// ─────────────────────────────────────────────────────────────────────────────

// GeoInfo is the result of geo resolution for an IP.
type GeoInfo struct {
	CountryISO  string // "US", "DE", "" if unknown
	CountryName string // "United States", "Germany", ""
	ASN         uint64 // 13335, 0 if unknown
	ASNOrg      string // "CLOUDFLARENET", ""
	IsAnycast   bool   // true if Cloudflare/CDN anycast
	IsCIDR      bool   // true if the IP is in the RU CIDR whitelist
}

// Resolve resolves geo data for an IP address, IPv4 or IPv6.
func (g *GeoResolver) Resolve(ipStr string) GeoInfo {
	var info GeoInfo
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return info
	}
	ip = ip.Unmap()

	countryDB, asnDB := g.dbs()

	// Country
	if countryDB != nil {
		rec := countryDB.Lookup(ip)
		if rec != nil {
			info.CountryISO = mmdbGetStr(rec, "country", "iso_code")
			info.CountryName = mmdbGetStr(rec, "country", "names", "en")
			// For some IPs (e.g. Cloudflare) country may be empty,
			// so fall back to registered_country
			if info.CountryISO == "" {
				info.CountryISO = mmdbGetStr(rec, "registered_country", "iso_code")
				info.CountryName = mmdbGetStr(rec, "registered_country", "names", "en")
			}
			// Normalize to our consistent English spelling — MaxMind ships some
			// exonyms (e.g. "Türkiye") where we prefer the canonical name ("Turkey").
			if canon := isoToCountryName[info.CountryISO]; canon != "" {
				info.CountryName = canon
			}
		}
	}

	// ASN
	if asnDB != nil {
		rec := asnDB.Lookup(ip)
		if rec != nil {
			info.ASN = mmdbGetUint64(rec, "autonomous_system_number")
			info.ASNOrg = mmdbGetStr(rec, "autonomous_system_organization")
		}
	}

	// Anycast: check by ASN, then by Cloudflare CIDR
	if anycastASNs[info.ASN] {
		info.IsAnycast = true
	} else if asnDB == nil {
		// If the ASN DB is not loaded, check the hardcoded CIDRs
		info.IsAnycast = cloudflareCIDRs.contains(ip)
	}

	// CIDR whitelist
	g.mu.RLock()
	info.IsCIDR = g.cidrWhitelist.contains(ip)
	g.mu.RUnlock()

	return info
}

// ─────────────────────────────────────────────────────────────────────────────
// Name generation
// ─────────────────────────────────────────────────────────────────────────────

// BuildName builds a human-readable config name from geo data.
// Format: "🇩🇪 Germany [CIDR]"  or  "☁️ Anycast [CIDR]"
func (g *GeoResolver) BuildName(info GeoInfo) string {
	var sb strings.Builder

	if info.IsAnycast {
		sb.WriteString("☁️ Anycast")
	} else if info.CountryName != "" {
		sb.WriteString(countryFlag(info.CountryISO))
		sb.WriteString(" ")
		sb.WriteString(info.CountryName)
	} else {
		sb.WriteString("🏳️ Unknown")
	}

	if info.IsCIDR {
		sb.WriteString(" [CIDR]")
	}

	return sb.String()
}

// ─────────────────────────────────────────────────────────────────────────────
// Cached DNS resolution
// ─────────────────────────────────────────────────────────────────────────────

// resolveHost resolves a name to an address, IPv4 when it has one. The answer,
// "" for none, is kept until the next fetch.
func (g *GeoResolver) resolveHost(host string) string {
	g.dnsMu.RLock()
	cached, ok := g.dnsCache[host]
	g.dnsMu.RUnlock()
	if ok {
		return cached
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result := ""
	if ips, err := net.DefaultResolver.LookupIPAddr(ctx, host); err == nil {
		for _, ip := range ips {
			if ip.IP.To4() != nil {
				result = ip.IP.String()
				break
			}
			if result == "" {
				result = ip.IP.String()
			}
		}
	}
	g.dnsMu.Lock()
	g.dnsCache[host] = result
	g.dnsMu.Unlock()
	return result
}

// resolveHosts looks up many names at once, so that renaming a list doesn't
// wait for them one after another — up to 3 s for each that doesn't answer.
func (g *GeoResolver) resolveHosts(hosts []string) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	for _, h := range hosts {
		if _, err := netip.ParseAddr(h); err == nil || h == "" {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(h string) {
			defer wg.Done()
			defer func() { <-sem }()
			g.resolveHost(h)
		}(h)
	}
	wg.Wait()
}

// ClearDNSCache clears the DNS cache. Call it before a new export cycle.
func (g *GeoResolver) ClearDNSCache() {
	g.dnsMu.Lock()
	g.dnsCache = make(map[string]string)
	g.dnsMu.Unlock()
}

// ─────────────────────────────────────────────────────────────────────────────
// Naming a config
// ─────────────────────────────────────────────────────────────────────────────

// NameFor is the name a config is published under: "🇩🇪 Germany", "☁️ Anycast",
// with " [CIDR]" for one on the RU whitelist. ok is false when nothing is known
// about it, and it keeps its own name.
//
// exitIP is the address the ping test saw it leave from, "" if unknown.
// srcIsCIDR is true for a config from a CIDR source.
func (g *GeoResolver) NameFor(n *Node, exitIP string, srcIsCIDR bool) (name string, ok bool) {
	if g == nil || n == nil || !g.hasDB() {
		return "", false
	}
	var hostInfo GeoInfo
	hostIP := n.Host
	if _, err := netip.ParseAddr(hostIP); err != nil {
		hostIP = g.resolveHost(n.Host)
	}
	if hostIP != "" {
		hostInfo = g.Resolve(hostIP)
	}
	named := func(info GeoInfo) (string, bool) {
		// CIDR: said by the config's own name, by its source, or its server's
		// address is on the whitelist.
		info.IsCIDR = srcIsCIDR || hostInfo.IsCIDR || strings.Contains(strings.ToUpper(n.Name), "CIDR")
		return g.BuildName(info), true
	}

	// A CDN in front of the server: it leaves from wherever the edge is at the
	// moment, so no country is promised.
	if hostInfo.IsAnycast || isCloudflareByNames(n.frontNames()...) {
		return named(GeoInfo{IsAnycast: true})
	}
	origISO, origCountry := parseCountryFromName(n.Name)
	// A name that says Russia is believed: many Russian servers have addresses of
	// foreign providers, which GeoLite2 puts in the US or elsewhere.
	if origISO == "RU" {
		return named(GeoInfo{CountryISO: "RU", CountryName: isoToCountryName["RU"]})
	}
	// Then the exit address, the config's own name, the server's address.
	exit := g.Resolve(exitIP)
	switch {
	case exit.IsAnycast:
		return named(GeoInfo{IsAnycast: true})
	case exit.CountryISO != "":
		return named(exit)
	case origISO != "":
		return named(GeoInfo{CountryISO: origISO, CountryName: origCountry})
	case hostInfo.CountryISO != "":
		return named(hostInfo)
	}
	if name, _ := named(GeoInfo{}); strings.Contains(name, "[CIDR]") {
		return name, true
	}
	return "", false
}

// frontNames are the names a config presents on its way to the server: the
// server's own, the Host header's, the TLS one — except REALITY's, which is
// somebody else's site it hides behind.
func (n *Node) frontNames() []string {
	names := []string{n.Host}
	if sp := n.stream(); sp != nil {
		names = append(names, sp.Host2)
		if sp.Security != "reality" {
			names = append(names, sp.SNI)
		}
	}
	return names
}

// renameLink gives a link another name. A vmess link has its name inside, in
// the JSON's "ps": v2rayN and v2rayNG cannot read one with "#name" after the
// base64 at all. Every other link has it after the "#".
func renameLink(raw, name string) string {
	if !strings.HasPrefix(raw, "vmess://") {
		return setNodeName(raw, name)
	}
	body := base64Prefix(strings.TrimSpace(nodeBody(raw)[len("vmess://"):]))
	decoded, err := ssDecodeBase64(body)
	var fields map[string]json.RawMessage
	if err != nil || json.Unmarshal([]byte(decoded), &fields) != nil {
		return setNodeName(raw, name) // the URI form: vmess://uuid@host…
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(name) != nil {
		return setNodeName(raw, name)
	}
	fields["ps"] = json.RawMessage(strings.TrimSpace(b.String()))
	b.Reset()
	if enc.Encode(fields) != nil {
		return setNodeName(raw, name)
	}
	return "vmess://" + base64.StdEncoding.EncodeToString([]byte(strings.TrimSpace(b.String())))
}

// ─────────────────────────────────────────────────────────────────────────────
// Global instance
// ─────────────────────────────────────────────────────────────────────────────

var geo *GeoResolver

// initGeo initializes the global GeoResolver. Called from main().
func initGeo() {
	fmt.Println("🌍  Initializing GeoIP...")
	geo = NewGeoResolver()
	fmt.Println()
}

// reloadGeoDatabases re-reads the MMDB files (from the user-selected paths or the
// auto-detected fallbacks). Called after the user picks new database files.
func reloadGeoDatabases() {
	if geo == nil {
		initGeo()
		return
	}
	geo.LoadDatabases()
}

// geoDBLoaded reports whether the Country / ASN databases are currently loaded.
func geoDBLoaded() (country, asn bool) {
	if geo == nil {
		return false, false
	}
	c, a := geo.dbs()
	return c != nil, a != nil
}

// isSrcCIDR reports whether the config's source is a CIDR source.
func isSrcCIDR(srcIdx int) bool {
	app.mu.RLock()
	defer app.mu.RUnlock()
	if srcIdx >= 0 && srcIdx < len(app.sources) && app.sources[srcIdx] != nil {
		return strings.Contains(strings.ToUpper(app.sources[srcIdx].URL), "CIDR")
	}
	return false
}
