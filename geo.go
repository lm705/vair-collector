package main

// geo.go — country / anycast / CIDR detection for VLESS configs.
// Renames the URL fragment (#...) into the form: 🇩🇪 Germany [CIDR]

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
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
	cidrWhitelist []*net.IPNet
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
var cloudflareCIDRs []*net.IPNet

func init() {
	cfRanges := []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	}
	for _, cidr := range cfRanges {
		_, ipnet, err := net.ParseCIDR(cidr)
		if err == nil {
			cloudflareCIDRs = append(cloudflareCIDRs, ipnet)
		}
	}
}

// Domain patterns that indicate the Cloudflare CDN.
// If host, sni or host2 ends with such a suffix it is Cloudflare.
var cloudflareDomainSuffixes = []string{
	".workers.dev",
	".pages.dev",
}

// isCloudflareByFields checks VLESS config fields for Cloudflare markers.
// Detects Workers, Pages and other CF services by domain suffixes.
func isCloudflareByFields(p *VlessParams) bool {
	fields := []string{p.Host, p.Host2, p.SNI}
	for _, f := range fields {
		fl := strings.ToLower(f)
		for _, suffix := range cloudflareDomainSuffixes {
			if strings.HasSuffix(fl, suffix) {
				return true
			}
		}
	}
	return false
}

// ─────────────────────────────────────────────────────────────────────────────
// ISO -> emoji flag
// ─────────────────────────────────────────────────────────────────────────────

func countryFlag(isoCode string) string {
	if len(isoCode) != 2 {
		return "🏳️"
	}
	isoCode = strings.ToUpper(isoCode)
	a := rune(isoCode[0]) - 'A' + 0x1F1E6
	b := rune(isoCode[1]) - 'A' + 0x1F1E6
	return string(a) + string(b)
}

// ─────────────────────────────────────────────────────────────────────────────
// Parse country from the original config name
// ─────────────────────────────────────────────────────────────────────────────

// parseFlagFromName extracts a country ISO code from an emoji flag in a string.
// 🇩🇪 -> "DE", 🇺🇸 -> "US". Empty string if there is no flag.
func parseFlagFromName(name string) string {
	runes := []rune(name)
	for i := 0; i < len(runes)-1; i++ {
		r1, r2 := runes[i], runes[i+1]
		if r1 >= 0x1F1E6 && r1 <= 0x1F1FF && r2 >= 0x1F1E6 && r2 <= 0x1F1FF {
			a := byte(r1-0x1F1E6) + 'A'
			b := byte(r2-0x1F1E6) + 'A'
			return string([]byte{a, b})
		}
	}
	return ""
}

// countryNameToISO maps country names to ISO codes (English, most common ones).
var countryNameToISO = map[string]string{
	"afghanistan": "AF", "albania": "AL", "algeria": "DZ", "argentina": "AR",
	"armenia": "AM", "australia": "AU", "austria": "AT", "azerbaijan": "AZ",
	"bahrain": "BH", "bangladesh": "BD", "belarus": "BY", "belgium": "BE",
	"bolivia": "BO", "bosnia": "BA", "brazil": "BR", "bulgaria": "BG",
	"cambodia": "KH", "cameroon": "CM", "canada": "CA", "chile": "CL",
	"china": "CN", "colombia": "CO", "costa rica": "CR", "croatia": "HR",
	"cuba": "CU", "cyprus": "CY", "czechia": "CZ", "czech republic": "CZ",
	"denmark": "DK", "dominican republic": "DO",
	"ecuador": "EC", "egypt": "EG", "el salvador": "SV", "estonia": "EE",
	"ethiopia": "ET", "finland": "FI", "france": "FR",
	"georgia": "GE", "germany": "DE", "ghana": "GH", "greece": "GR",
	"guatemala": "GT", "honduras": "HN", "hong kong": "HK", "hungary": "HU",
	"iceland": "IS", "india": "IN", "indonesia": "ID", "iran": "IR",
	"iraq": "IQ", "ireland": "IE", "israel": "IL", "italy": "IT",
	"jamaica": "JM", "japan": "JP", "jordan": "JO", "kazakhstan": "KZ",
	"kenya": "KE", "south korea": "KR", "korea": "KR", "kuwait": "KW",
	"kyrgyzstan": "KG", "latvia": "LV", "lebanon": "LB", "libya": "LY",
	"liechtenstein": "LI", "lithuania": "LT", "luxembourg": "LU",
	"malaysia": "MY", "maldives": "MV", "malta": "MT", "mexico": "MX",
	"moldova": "MD", "mongolia": "MN", "montenegro": "ME", "morocco": "MA",
	"myanmar": "MM", "nepal": "NP", "netherlands": "NL", "the netherlands": "NL",
	"new zealand": "NZ", "nigeria": "NG", "north macedonia": "MK", "norway": "NO",
	"oman": "OM", "pakistan": "PK", "panama": "PA", "paraguay": "PY",
	"peru": "PE", "philippines": "PH", "poland": "PL", "portugal": "PT",
	"qatar": "QA", "romania": "RO", "russia": "RU", "saudi arabia": "SA",
	"senegal": "SN", "serbia": "RS", "singapore": "SG", "slovakia": "SK",
	"slovenia": "SI", "south africa": "ZA", "spain": "ES", "sri lanka": "LK",
	"sweden": "SE", "switzerland": "CH", "syria": "SY", "taiwan": "TW",
	"tajikistan": "TJ", "tanzania": "TZ", "thailand": "TH", "tunisia": "TN",
	"turkey": "TR", "turkmenistan": "TM", "ukraine": "UA",
	"united arab emirates": "AE", "uae": "AE",
	"united kingdom": "GB", "uk": "GB", "united states": "US", "usa": "US", "us": "US",
	"uruguay": "UY", "uzbekistan": "UZ", "venezuela": "VE", "vietnam": "VN",
	"yemen": "YE", "zambia": "ZM", "zimbabwe": "ZW",
}

// isoToCountryName is the reverse map: ISO -> English name.
var isoToCountryName map[string]string

// titleCaseWords upper-cases the first letter of every space-separated word.
// The country-name keys are plain ASCII, so byte handling is enough
// ("costa rica" → "Costa Rica", "argentina" → "Argentina").
func titleCaseWords(s string) string {
	parts := strings.Fields(s)
	for i, p := range parts {
		if len(p) > 0 && p[0] >= 'a' && p[0] <= 'z' {
			parts[i] = string(p[0]-32) + p[1:]
		}
	}
	return strings.Join(parts, " ")
}

func init() {
	// Reverse the name→ISO map, keeping the longest (fullest) name per ISO, then
	// Title-Case it so a config identified only by the source-name text still gets
	// a properly capitalized country (e.g. "argentina" → "Argentina").
	rawLongest := make(map[string]string)
	for name, iso := range countryNameToISO {
		if existing, ok := rawLongest[iso]; !ok || len(name) > len(existing) {
			rawLongest[iso] = name
		}
	}
	isoToCountryName = make(map[string]string)
	for iso, name := range rawLongest {
		isoToCountryName[iso] = titleCaseWords(name)
	}
	// Override with nicer canonical names
	canonical := map[string]string{
		"AE": "United Arab Emirates", "AM": "Armenia", "AT": "Austria", "AU": "Australia",
		"BA": "Bosnia", "BD": "Bangladesh", "BE": "Belgium", "BG": "Bulgaria",
		"BR": "Brazil", "BY": "Belarus", "CA": "Canada", "CH": "Switzerland",
		"CL": "Chile", "CN": "China", "CO": "Colombia", "CR": "Costa Rica",
		"CY": "Cyprus", "CZ": "Czechia", "DE": "Germany", "DK": "Denmark",
		"EE": "Estonia", "EG": "Egypt", "ES": "Spain", "FI": "Finland",
		"FR": "France", "GB": "United Kingdom", "GE": "Georgia", "GR": "Greece",
		"HK": "Hong Kong", "HR": "Croatia", "HU": "Hungary", "ID": "Indonesia",
		"IE": "Ireland", "IL": "Israel", "IN": "India", "IR": "Iran",
		"IS": "Iceland", "IT": "Italy", "JP": "Japan", "KR": "South Korea",
		"KZ": "Kazakhstan", "LT": "Lithuania", "LU": "Luxembourg", "LV": "Latvia",
		"MD": "Moldova", "MX": "Mexico", "MY": "Malaysia", "NL": "Netherlands",
		"NO": "Norway", "NZ": "New Zealand", "PH": "Philippines", "PK": "Pakistan",
		"PL": "Poland", "PT": "Portugal", "RO": "Romania", "RS": "Serbia",
		"RU": "Russia", "SA": "Saudi Arabia", "SE": "Sweden", "SG": "Singapore",
		"SK": "Slovakia", "TH": "Thailand", "TR": "Turkey", "TW": "Taiwan",
		"UA": "Ukraine", "US": "United States", "UZ": "Uzbekistan", "VN": "Vietnam",
		"ZA": "South Africa",
	}
	for iso, name := range canonical {
		isoToCountryName[iso] = name
	}
}

// parseCountryFromName tries to extract the country from the original config name.
// It first looks for an emoji flag, then for a country name in the text.
// Returns the ISO code and English name, or "", "" if nothing is found.
func parseCountryFromName(name string) (iso, countryName string) {
	// 1. Emoji flag
	if flagISO := parseFlagFromName(name); flagISO != "" {
		if cn, ok := isoToCountryName[flagISO]; ok {
			return flagISO, cn
		}
		return flagISO, flagISO
	}

	// 2. Country name in text (find the longest word-based match)
	lower := strings.ToLower(name)
	bestISO, bestName := "", ""
	bestLen := 0
	for cn, ci := range countryNameToISO {
		idx := strings.Index(lower, cn)
		if idx < 0 || len(cn) <= bestLen {
			continue
		}
		// Check word boundaries (no letter immediately before/after the match)
		endIdx := idx + len(cn)
		runesBefore := []rune(lower[:idx])
		runesAfter := []rune(lower[endIdx:])
		if len(runesBefore) > 0 && isLetter(runesBefore[len(runesBefore)-1]) {
			continue
		}
		if len(runesAfter) > 0 && isLetter(runesAfter[0]) {
			continue
		}
		bestISO = ci
		bestLen = len(cn)
		if canonical, ok := isoToCountryName[ci]; ok {
			bestName = canonical
		} else {
			bestName = cn
		}
	}
	return bestISO, bestName
}

func isLetter(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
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
	fmt.Printf("  ✅  CIDR whitelist: %d entries loaded\n", len(nets))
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

func fetchCIDRWhitelist(url string) ([]*net.IPNet, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("fetch: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	var nets []*net.IPNet
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}

		// May be a CIDR (1.2.3.0/24) or a single IP (1.2.3.4)
		if strings.Contains(line, "/") {
			_, ipnet, err := net.ParseCIDR(line)
			if err == nil {
				nets = append(nets, ipnet)
			}
		} else {
			ip := net.ParseIP(strings.TrimSpace(line))
			if ip != nil {
				ip4 := ip.To4()
				if ip4 != nil {
					nets = append(nets, &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)})
				}
			}
		}
	}
	return nets, scanner.Err()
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

// Resolve resolves geo data for an IPv4 address (string).
func (g *GeoResolver) Resolve(ipStr string) GeoInfo {
	var info GeoInfo
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return info
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return info // IPv6 is not supported yet
	}

	var ipArr [4]byte
	copy(ipArr[:], ip4)

	countryDB, asnDB := g.dbs()

	// Country
	if countryDB != nil {
		rec := countryDB.LookupIPv4(ipArr)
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
		rec := asnDB.LookupIPv4(ipArr)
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
		for _, cidr := range cloudflareCIDRs {
			if cidr.Contains(ip) {
				info.IsAnycast = true
				break
			}
		}
	}

	// CIDR whitelist
	g.mu.RLock()
	wl := g.cidrWhitelist
	g.mu.RUnlock()
	for _, cidr := range wl {
		if cidr.Contains(ip) {
			info.IsCIDR = true
			break
		}
	}

	return info
}

// ─────────────────────────────────────────────────────────────────────────────
// Name generation and VLESS config renaming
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

// resolveHost resolves a domain name to an IPv4 address (string).
// The result is cached for the whole export cycle.
// Returns "" if resolution fails.
func (g *GeoResolver) resolveHost(host string) string {
	// Check the cache
	g.dnsMu.RLock()
	cached, ok := g.dnsCache[host]
	g.dnsMu.RUnlock()
	if ok {
		return cached
	}

	// DNS resolution with a timeout
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		// Cache the empty result to avoid repeating
		g.dnsMu.Lock()
		g.dnsCache[host] = ""
		g.dnsMu.Unlock()
		return ""
	}

	// Find the first IPv4
	result := ""
	for _, ip := range ips {
		if ip.IP.To4() != nil {
			result = ip.IP.String()
			break
		}
	}

	g.dnsMu.Lock()
	g.dnsCache[host] = result
	g.dnsMu.Unlock()
	return result
}

// ClearDNSCache clears the DNS cache. Call it before a new export cycle.
func (g *GeoResolver) ClearDNSCache() {
	g.dnsMu.Lock()
	g.dnsCache = make(map[string]string)
	g.dnsMu.Unlock()
}

// ─────────────────────────────────────────────────────────────────────────────
// VLESS config renaming
// ─────────────────────────────────────────────────────────────────────────────

// RenameVlessRaw renames the fragment (#...) in a VLESS URL.
// exitIP is the real exit IP from the ping test.
// srcIsCIDR is true if the config came from a CIDR source.
//
// CIDR is determined from 3 sources (OR):
//  1. The original name contains "[CIDR]" or "CIDR"
//  2. srcIsCIDR (the source URL contains "CIDR")
//  3. The host IP is in the whitelist (hxehex)
func (g *GeoResolver) RenameVlessRaw(raw string, p *VlessParams, exitIP string, srcIsCIDR bool) (newRaw, newName string) {
	if g == nil || !g.hasDB() {
		return raw, p.Name
	}

	// ── 0. CIDR from the original name ──────────────────────────────────
	origName := p.Name
	if decoded, err := url.PathUnescape(origName); err == nil {
		origName = decoded
	}
	origHasCIDR := srcIsCIDR || strings.Contains(strings.ToUpper(origName), "CIDR")

	// ── 1. Resolve the host IP ────────────────────────────────────────────
	hostIP := ""
	if ip := net.ParseIP(p.Host); ip != nil {
		hostIP = p.Host
	} else {
		hostIP = g.resolveHost(p.Host)
	}
	hostResolved := hostIP != "" && net.ParseIP(hostIP) != nil

	// ── 2. Check the host: anycast and CIDR (whitelist) ───────────────────
	var hostInfo GeoInfo
	if hostResolved {
		hostInfo = g.Resolve(hostIP)
	}

	// Combine CIDR from all sources
	isCIDR := origHasCIDR || hostInfo.IsCIDR

	// Anycast host -> "☁️ Anycast" (exit IP is unstable for a CDN)
	// Also detect Cloudflare Workers/Pages by the host/sni fields
	cfDetected := hostInfo.IsAnycast || isCloudflareByFields(p)
	if cfDetected {
		info := GeoInfo{IsAnycast: true, IsCIDR: isCIDR}
		newName = g.BuildName(info)
		base, _ := splitFragment(raw)
		return base + "#" + url.PathEscape(newName), newName
	}

	// ── 3. Determine the country ────────────────────────────────────────────

	// If the original name clearly says Russia, trust it without checks.
	// Many RU configs use IPs from foreign providers (Sprint, etc.),
	// and GeoLite2/exitIP wrongly report US or another country.
	if origISO, _ := parseCountryFromName(origName); origISO == "RU" {
		info := GeoInfo{CountryISO: "RU", CountryName: "Russia", IsCIDR: isCIDR}
		newName = g.BuildName(info)
		base, _ := splitFragment(raw)
		return base + "#" + url.PathEscape(newName), newName
	}

	// Priority for the rest: exitIP > original name > hostIP
	var info GeoInfo
	if exitIP != "" && net.ParseIP(exitIP) != nil {
		info = g.Resolve(exitIP)
		// If the exit IP is also anycast (Cloudflare) -> mark as Anycast
		if info.IsAnycast {
			info.IsCIDR = isCIDR
			newName = g.BuildName(info)
			base, _ := splitFragment(raw)
			return base + "#" + url.PathEscape(newName), newName
		}
	}

	// If the exit IP gave no country, try the original config name
	if info.CountryISO == "" {
		if origISO, origCountry := parseCountryFromName(origName); origISO != "" {
			info.CountryISO = origISO
			info.CountryName = origCountry
		}
	}

	// Last fallback — the host IP
	if info.CountryISO == "" && hostResolved {
		info = hostInfo
	}

	info.IsCIDR = isCIDR

	if info.CountryISO == "" && !info.IsAnycast && !info.IsCIDR {
		return raw, p.Name
	}

	newName = g.BuildName(info)

	base, _ := splitFragment(raw)
	return base + "#" + url.PathEscape(newName), newName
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

// geoRenameRaw renames a VLESS config fragment via the global geo resolver.
// exitIP is the real exit IP. srcIsCIDR means the config came from a CIDR source.
// Returns raw unchanged when renaming is turned off in settings.
func geoRenameRaw(raw, exitIP string, srcIsCIDR bool) string {
	if geo == nil || !renameEnabled() {
		return raw
	}
	n, err := parseNode(raw)
	if err != nil {
		return raw
	}
	renamed, _ := geo.RenameVlessRaw(raw, renameShim(n), exitIP, srcIsCIDR)
	return renamed
}

// renameShim projects any node into the minimal VlessParams RenameVlessRaw needs
// (Name/Host + the Host2/SNI fields used for Cloudflare-by-domain detection), so
// geo-renaming works for every protocol, not just VLESS.
func renameShim(n *Node) *VlessParams {
	p := &VlessParams{Name: n.Name, Host: n.Host}
	switch n.Kind {
	case KindVLESS:
		if n.Vless != nil {
			p.Host2, p.SNI = n.Vless.Host2, n.Vless.SNI
		}
	case KindTrojan:
		if n.Trojan != nil {
			p.Host2, p.SNI = n.Trojan.Host2, n.Trojan.SNI
		}
	case KindVMess:
		if n.Vmess != nil {
			p.Host2, p.SNI = n.Vmess.Host2, n.Vmess.SNI
		}
	case KindHysteria2:
		if n.Hysteria2 != nil {
			p.SNI = n.Hysteria2.SNI
		}
	case KindTUIC:
		if n.TUIC != nil {
			p.SNI = n.TUIC.SNI
		}
	case KindAnyTLS:
		if n.AnyTLS != nil {
			p.SNI = n.AnyTLS.SNI
		}
	}
	return p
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
