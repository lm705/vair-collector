# Vair Collector

**English** | [Русский](README_RU.md) | [فارسی](README_FA.md) | [中文](README_ZH.md)

Vair Collector gathers free proxy configurations — **VLESS, VMess, Trojan, Shadowsocks, Hysteria2, Hysteria, TUIC and AnyTLS** — from public sources, tests them for availability and speed, and publishes the best ones to a GitHub repository and/or local files. It is the companion tool that builds the config list for the [**Vair**](https://github.com/lm705/vair) client.

It runs as a local web app at `http://localhost:8080`, testing configs through [Xray-core](https://github.com/XTLS/Xray-core) (and, optionally, [sing-box](https://github.com/SagerNet/sing-box) for Hysteria2 / Hysteria / TUIC / AnyTLS).

Only on **Windows**.

[![Download](https://img.shields.io/github/downloads/lm705/vair-collector/total?label=Download&logo=github)](https://github.com/lm705/vair-collector/releases)

> 💡 Please post suggestions, bugs and any feedback in [**Issues**](https://github.com/lm705/vair-collector/issues).

## How it works

The pipeline runs in stages and can repeat automatically (**Auto Run**):

1. **Fetch** — downloads configs of the enabled protocols from every source (a URL or a local file), then removes duplicates (see below).
2. **Stage 1 · Ping** — measures real-delay latency for each config through its engine (Xray-core or sing-box); dead ones are dropped.
3. **Stage 2 · Speed** — re-pings the alive configs and measures real download speed.
4. **Publish** — renames the best configs (country flag by geo-IP) and writes them to your GitHub repository and/or local files, split by protocol however you like.

The Vair client then loads that published list.

**Deduplication** is by *identity*, not text: two URLs that reach the same server with the same credentials and transport collapse into one, regardless of query-parameter order, cosmetic parameters (`encryption=none`, header-type casing) or the `#name`.

## Features

- **Protocols** — VLESS, VMess, Trojan, Shadowsocks (xray) and Hysteria2, Hysteria (v1), TUIC, AnyTLS, Shadowsocks over ShadowTLS (sing-box). A multi-select in Auto Run controls which ones are loaded and tested.
- **Config Sources** — add / remove / disable URL **and local-file** sources right in the UI, organized into group tabs; each shows how many configs it contributed. Local files are re-read from disk on every run. Besides share-link lists (plain or base64), a source may be a **Clash / mihomo subscription** (a YAML `proxies:` list): each proxy becomes the share link for the same connection; types the collector doesn't test (wireguard, socks5, http, ssr, snell, …) are skipped and the console says how many.
- **Engines** — pick the `xray` and `sing-box` binaries by their location on your computer (Auto Run → Engines); their versions are shown there. The probe configs are written for **Xray-core 26.12.22** and **sing-box 1.14.11**. Since xray 26 refuses some links still common in public lists — `allowInsecure`, VLESS / Trojan without TLS to a public address, the HTTP/2 and QUIC transports, old Shadowsocks ciphers — those are tested through sing-box; links that neither engine can run (e.g. VLESS over mKCP without TLS to a public address) are marked with the reason. Newer link parameters are supported: `pcs` / `vcn` (certificate pin), `ech`, `pqv`, VLESS `encryption`, xhttp `mode` / `extra`, gRPC `mode` / `authority`, `fm` (finalmask), mKCP `headerType` / `seed`, Hysteria2 port hopping (`mport`, `host:443,5000-6000`) and speeds.
- **Publish anywhere, per protocol** — write to your GitHub `owner/repo` and/or local files, with a separate protocol subset per file (e.g. VLESS → `vless_alive.txt`, Trojan + SS → `trojan_ss.txt`) and its own subscription title.
- **Auto Run** — scheduled Fetch → Ping → Speed cycles, with a sequential or parallel timer.
- **Run History & snapshots** — every run is saved; **View** opens its full results (Stage 1 / Stage 2 / Rename) in a new read-only tab.
- **Geo-renaming** *(optional)* — configs are renamed with a country flag (e.g. `🇩🇪 Germany`) using GeoLite2; toggle it and pick the databases in **Auto Run → Rename configs**.
- **Testing settings**, **Export / Import**, a **light / dark theme** switcher, and a virtual-scrolled UI that handles 100k+ configs smoothly.

## Quick start

1. Download `vair-collector_<version>_windows.zip` from the [latest release](https://github.com/lm705/vair-collector/releases/latest) and unzip it.
2. Get the engines: run `powershell -ExecutionPolicy Bypass -File download-engines.ps1` in the folder — it downloads the tested `xray.exe` and `sing-box.exe` and checks their SHA-256. Or put them there yourself from [Xray-core releases](https://github.com/XTLS/Xray-core/releases) and [sing-box releases](https://github.com/SagerNet/sing-box/releases).
3. `sing-box.exe` is optional, but without it Hysteria2 / Hysteria / TUIC / AnyTLS and the configs xray refuses can't be tested.
4. *(optional, for country flags)* get `GeoLite2-Country.mmdb` and `GeoLite2-ASN.mmdb` from [MaxMind](https://www.maxmind.com/) — place them next to the executable, or select them later in **Auto Run → Rename configs**.
5. Run:
   ```
   vair-collector.exe xray.exe sing-box.exe
   ```
   Both binaries are also auto-detected next to the executable, and their locations can be set from **Auto Run → Engines**, so the arguments are optional.
6. The console asks for the web UI port — Enter keeps the suggested one (the port used last time, `8080` the first time); with no answer it is taken after 20 seconds. To skip the question, give the port on the command line: `vair-collector.exe --port 8090`.
7. Open `http://localhost:<port>` in your browser.

**Updating:** replace `vair-collector.exe` and `download-engines.ps1` with the new ones and run the script again: it downloads the engine versions this release was tested with. Your settings are kept.

### Build from source

Requires [Go](https://go.dev/) 1.22+:

```
go build -o vair-collector.exe .
go test ./...
```

`go test` also runs every kind of generated probe config through the real engines and pings through local xray / sing-box servers when `xray.exe` and `sing-box.exe` sit next to the sources.

## Configuration

There are **no preconfigured sources or credentials** in the source code. Add them in the UI:

- **Auto Run → Config Sources** — source URLs and/or local config files (**📄 Add file(s)**). Each row shows its config count after a fetch; local files are re-read from disk on **Apply & Reload**.
- **Auto Run → Protocols to load & test** — the multi-select of which protocols to collect and test.
- **Auto Run → Engines** — the location of `xray.exe` and `sing-box.exe` on your computer.
- **Auto Run → GitHub Publish** — the destination `owner` / `repo`, your personal access token (PAT), and one or more **files, each with its own protocol subset** (e.g. VLESS → `vless_alive.txt`). The files always go to the `main` branch; a repository without one gets them on its default branch.
- **Auto Run → Save configs to a file** — the same per-protocol files, written locally.
- **Subscription title** — an optional field of every published file. The file then starts with `# profile-title: <title>`, the name clients such as Vair and Hiddify show for the subscription. Empty — no such line.

All settings are stored locally in:

```
%LOCALAPPDATA%\vair-collector\vair-collector-settings.json
```

The **📁 Open folder** button in the Auto Run tab reveals it. This file holds your GitHub token — it is never committed to git and never shown on the page. Use **Export / Import** to move your setup between machines: the exported file holds the token too, so keep it private. The import leaves the engine paths and the port as they are on this machine.

The web interface answers only on the computer the collector runs on. To open it from another one, use an SSH tunnel: `ssh -L 8080:localhost:8080 user@server`, then `http://localhost:8080`.

When Auto Run is stopped in the middle of a run, that run publishes and saves nothing: the previous lists stay.

### Config renaming (GeoIP)

By default the collector renames each published config with its country flag and name (e.g. `🇩🇪 Germany`), detected by IP. You control this in **Auto Run → Rename configs**:

- **Off** — configs are published with their original names, and no GeoIP databases are needed.
- **On** — click **Choose file…** to select the MaxMind **GeoLite2** databases on your computer:
  - **GeoLite2-Country.mmdb** — sets the country flag and name.
  - **GeoLite2-ASN.mmdb** — adds Cloudflare / anycast (`☁️ Anycast`) detection.

If you don't select them, the app falls back to auto-detecting the two files next to the executable. The databases are free (registration required) from [MaxMind](https://www.maxmind.com/) in **MMDB** format; a selected file is copied into the settings folder above.

### How renaming works

When renaming is on, each published config's name is rebuilt from geo data — the connection itself is never touched. The name is the link's `#name`; for VMess it is the `ps` field inside the link, because v2rayN and v2rayNG cannot read a VMess link with a `#name` after it. For every config the collector combines several signals, in priority order: the **exit IP** measured during the ping test (most trusted), then the **original name** (a flag emoji or country word already in it), then the **host** resolved to an IP by DNS.

The steps:

1. **CIDR tag** — the name gets a `[CIDR]` suffix if the original name or the source URL contains `CIDR`, or the host IP is in the [RU-mobile whitelist](https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/cidrwhitelist.txt).
2. **Anycast check** — if the server is on a CDN (see below) the name becomes `☁️ Anycast`, because a CDN's exit IP can't be pinned to one country.
3. **Country** — otherwise the country comes from the exit IP (via GeoLite2-Country), then the original name, then the host IP. A name that clearly says *Russia* is trusted as-is, because many RU configs use foreign-provider IPs that geolocate wrong.
4. **Build** — `flag + country [+ CIDR]`, e.g. `🇩🇪 Germany` or `🇷🇺 Russia [CIDR]`. Country names are normalized to consistent English (`Türkiye → Turkey`).
5. **Order** — by name, Russia last; under one name the fastest first.

The Rename tab and both exports go through the same steps, so the names and the order there are the ones that will be published. IPv6 servers and exit IPs are recognized too.

**Anycast detection** labels a server `☁️ Anycast` when any of these hold:

- its ASN is a known anycast AS (Cloudflare `13335` / `209242`) — needs **GeoLite2-ASN**;
- (ASN DB absent) its IP falls inside a built-in Cloudflare range;
- its host, Host header or SNI ends in `.workers.dev` or `.pages.dev` (except a REALITY SNI: that is somebody else's site the server hides behind).

So GeoLite2-**Country** drives the flag & name, and GeoLite2-**ASN** drives anycast detection — which is why the two databases are selected separately.

## Disclaimer

This software is provided "as is", without any express or implied warranties.

Vair Collector is a technical tool for **collecting, testing, and publishing** network-protocol configurations. **This is not advertising, promotion, or provision of VPN services.** The program is not a VPN provider, includes no servers of its own, and does not provide access to blocked resources.

You choose which sources to collect from and whether, what, and where to publish (your own GitHub repository and/or a local file). You are solely responsible for how you use the collected data, for respecting the terms and licenses of the source repositories, and for complying with the laws of your jurisdiction.

>## Support
>
>The "payment" address information is provided for informational purposes only. The listed addresses were obtained from public sources and do not belong to the project author.
>
>ERC20:
>
>*0x37072eb42019a258a801df002e5c8d5542709165*
>
>TRC20:
>
>*TGz3wkGFL7PNjSoxpDnM5WgXEvod3qfz3k*
>
>SOL:
>
>*F7pVS8N74ARDJYmiTqFeViRVHZhXJ8toJsxyrmWstfmi*
>
>TON:
>
>*UQBxGaG0hBVKarg6TJVaqvCN0hOFAodQjnCZ9rdnUaWxcbDV*

## Repository statistics

![](https://komarev.com/ghpvc/?username=lm705&label=Visitors&color=0e75b6&style=flat)
<a href="https://www.star-history.com/?repos=lm705%2Fvair-collector&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=lm705/vair-collector&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=lm705/vair-collector&type=date&legend=top-left" />
   <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=lm705/vair-collector&type=date&legend=top-left" />
 </picture>
</a>
