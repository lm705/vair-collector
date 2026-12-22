package main

// countries.go — country names: ISO code → the English name configs are given,
// and the names (with their other spellings) looked for in a config's own name.

import "strings"

// isoNames is every ISO 3166-1 country, "CODE Name". A flag whose code is not
// here (🇺🇳, 🇪🇺 — feeds use them for "somewhere") is no country.
const isoNames = `AD Andorra|AE United Arab Emirates|AF Afghanistan|AG Antigua and Barbuda|AI Anguilla|AL Albania|AM Armenia|AO Angola|AR Argentina|AT Austria|AU Australia|AW Aruba|AX Aland Islands|AZ Azerbaijan|BA Bosnia|BB Barbados|BD Bangladesh|BE Belgium|BF Burkina Faso|BG Bulgaria|BH Bahrain|BI Burundi|BJ Benin|BM Bermuda|BN Brunei|BO Bolivia|BR Brazil|BS Bahamas|BT Bhutan|BW Botswana|BY Belarus|BZ Belize|CA Canada|CD DR Congo|CF Central African Republic|CG Congo|CH Switzerland|CI Ivory Coast|CL Chile|CM Cameroon|CN China|CO Colombia|CR Costa Rica|CU Cuba|CV Cape Verde|CW Curacao|CY Cyprus|CZ Czechia|DE Germany|DJ Djibouti|DK Denmark|DM Dominica|DO Dominican Republic|DZ Algeria|EC Ecuador|EE Estonia|EG Egypt|ER Eritrea|ES Spain|ET Ethiopia|FI Finland|FJ Fiji|FO Faroe Islands|FR France|GA Gabon|GB United Kingdom|GD Grenada|GE Georgia|GF French Guiana|GG Guernsey|GH Ghana|GI Gibraltar|GL Greenland|GM Gambia|GN Guinea|GP Guadeloupe|GQ Equatorial Guinea|GR Greece|GT Guatemala|GU Guam|GW Guinea-Bissau|GY Guyana|HK Hong Kong|HN Honduras|HR Croatia|HT Haiti|HU Hungary|ID Indonesia|IE Ireland|IL Israel|IM Isle of Man|IN India|IQ Iraq|IR Iran|IS Iceland|IT Italy|JE Jersey|JM Jamaica|JO Jordan|JP Japan|KE Kenya|KG Kyrgyzstan|KH Cambodia|KR South Korea|KW Kuwait|KY Cayman Islands|KZ Kazakhstan|LA Laos|LB Lebanon|LC Saint Lucia|LI Liechtenstein|LK Sri Lanka|LR Liberia|LS Lesotho|LT Lithuania|LU Luxembourg|LV Latvia|LY Libya|MA Morocco|MC Monaco|MD Moldova|ME Montenegro|MG Madagascar|MK North Macedonia|ML Mali|MM Myanmar|MN Mongolia|MO Macau|MQ Martinique|MR Mauritania|MT Malta|MU Mauritius|MV Maldives|MW Malawi|MX Mexico|MY Malaysia|MZ Mozambique|NA Namibia|NC New Caledonia|NE Niger|NG Nigeria|NI Nicaragua|NL Netherlands|NO Norway|NP Nepal|NZ New Zealand|OM Oman|PA Panama|PE Peru|PF French Polynesia|PG Papua New Guinea|PH Philippines|PK Pakistan|PL Poland|PR Puerto Rico|PS Palestine|PT Portugal|PY Paraguay|QA Qatar|RE Reunion|RO Romania|RS Serbia|RU Russia|RW Rwanda|SA Saudi Arabia|SC Seychelles|SD Sudan|SE Sweden|SG Singapore|SI Slovenia|SK Slovakia|SL Sierra Leone|SM San Marino|SN Senegal|SO Somalia|SR Suriname|SV El Salvador|SY Syria|SZ Eswatini|TD Chad|TG Togo|TH Thailand|TJ Tajikistan|TL Timor-Leste|TM Turkmenistan|TN Tunisia|TR Turkey|TT Trinidad and Tobago|TW Taiwan|TZ Tanzania|UA Ukraine|UG Uganda|US United States|UY Uruguay|UZ Uzbekistan|VA Vatican City|VC Saint Vincent|VE Venezuela|VG British Virgin Islands|VI US Virgin Islands|VN Vietnam|XK Kosovo|YE Yemen|ZA South Africa|ZM Zambia|ZW Zimbabwe`

// countryAliases are the other ways a country is written in config names.
var countryAliases = map[string]string{
	"czech republic": "CZ", "holland": "NL", "korea": "KR", "russian federation": "RU",
	"uae": "AE", "uk": "GB", "us": "US", "usa": "US", "türkiye": "TR",
}

// isoToCountryName maps an ISO code to the name configs are given.
var isoToCountryName = map[string]string{}

// countryNameToISO maps a name as it is met in config names, in lower case.
var countryNameToISO = map[string]string{}

func init() {
	for _, e := range strings.Split(isoNames, "|") {
		iso, name, _ := strings.Cut(e, " ")
		isoToCountryName[iso] = name
		countryNameToISO[strings.ToLower(name)] = iso
	}
	for name, iso := range countryAliases {
		countryNameToISO[name] = iso
	}
	// Short names that are words or people's names in the text of a config name
	// more often than they are the country.
	for _, name := range []string{"chad", "guinea", "jersey", "mali", "niger", "togo", "dominica", "congo", "benin"} {
		delete(countryNameToISO, name)
	}
}

// countryFlag is the emoji flag of an ISO code.
func countryFlag(isoCode string) string {
	if len(isoCode) != 2 {
		return "🏳️"
	}
	isoCode = strings.ToUpper(isoCode)
	a := rune(isoCode[0]) - 'A' + 0x1F1E6
	b := rune(isoCode[1]) - 'A' + 0x1F1E6
	return string(a) + string(b)
}

// parseFlagFromName returns the ISO code of the first country's flag in a name
// (🇩🇪 → "DE"), "" when there is none.
func parseFlagFromName(name string) string {
	runes := []rune(name)
	indicator := func(r rune) bool { return r >= 0x1F1E6 && r <= 0x1F1FF }
	for i := 0; i < len(runes)-1; i++ {
		if !indicator(runes[i]) || !indicator(runes[i+1]) {
			continue
		}
		iso := string([]byte{byte(runes[i]-0x1F1E6) + 'A', byte(runes[i+1]-0x1F1E6) + 'A'})
		if _, ok := isoToCountryName[iso]; ok {
			return iso
		}
		i++ // two indicators are one flag: the next one starts after them
	}
	return ""
}

// parseCountryFromName reads the country out of a config's own name: the first
// flag, else the longest country name in the text (the first of two as long).
// "", "" when there is neither.
func parseCountryFromName(name string) (iso, countryName string) {
	if iso := parseFlagFromName(name); iso != "" {
		return iso, isoToCountryName[iso]
	}
	lower := strings.ToLower(name)
	best, bestAt := "", -1
	for cn := range countryNameToISO {
		if len(cn) < len(best) {
			continue
		}
		text, word := lower, cn
		if len(cn) == 2 {
			// "US" and "UK" are countries; "us" is in every other "join us".
			text, word = name, strings.ToUpper(cn)
		}
		if at := wordIndex(text, word); at >= 0 && (len(cn) > len(best) || at < bestAt) {
			best, bestAt = cn, at
		}
	}
	if best == "" {
		return "", ""
	}
	iso = countryNameToISO[best]
	return iso, isoToCountryName[iso]
}

// wordIndex is where word stands in s with no Latin letter on either side of
// it, -1 when nowhere.
func wordIndex(s, word string) int {
	letter := func(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }
	for from := 0; ; {
		i := strings.Index(s[from:], word)
		if i < 0 {
			return -1
		}
		i += from
		end := i + len(word)
		if (i == 0 || !letter(s[i-1])) && (end == len(s) || !letter(s[end])) {
			return i
		}
		from = i + 1
	}
}
