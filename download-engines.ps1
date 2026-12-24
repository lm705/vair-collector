# download-engines.ps1 - fetch the proxy engines vair-collector tests through
# (xray.exe, sing-box.exe) into this folder:
#
#     powershell -ExecutionPolicy Bypass -File download-engines.ps1
#
# The versions are pinned below, each archive with its SHA-256: the collector's
# probe configs are written for these engines (xray 26.11 dropped allowInsecure,
# the HTTP/2 transport and plaintext VLESS/Trojan to public addresses, and moved
# mKCP's obfuscation to finalmask, 26.12 the lists of servers - see xray.go), and a download that differs
# - a re-uploaded asset, a damaged transfer - stops the script instead of
# replacing a working engine.
#
# Another version: -XrayVersion vX.Y.Z / -SingboxVersion vX.Y.Z. Its archive is
# checked against the SHA-256 GitHub lists for the release asset; when that
# cannot be read the script stops. -Only xray / -Only singbox fetches one.

param(
    [string]$XrayVersion    = "",
    [string]$SingboxVersion = "",
    [ValidateSet("", "xray", "singbox")]
    [string]$Only = ""
)

$ErrorActionPreference = "Stop"
$ProgressPreference    = "SilentlyContinue"   # the bar makes a download in 5.1 many times slower
Set-Location $PSScriptRoot

# Update the version and the hash together, after testing the new engine
# (go test ./... runs every probe config through both engines).
$PinnedXray    = "v26.12.22"
$PinnedSingbox = "v1.14.11"
$PinnedSha256 = @{
    "XTLS/Xray-core/v26.12.22/Xray-windows-64.zip"                  = "911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d"
    "SagerNet/sing-box/v1.14.11/sing-box-1.14.11-windows-amd64.zip" = "8cccfc8e6c8f1fe5c52095f62140b86c0b507a94b94010db4281b7dec7c27405"
}

# GitHub's release CDN needs TLS 1.2+; Windows PowerShell 5.1 still negotiates
# 1.0/1.1 by default, which drops mid-transfer.
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
try {
    [Net.ServicePointManager]::SecurityProtocol = `
        [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls13
} catch {}

function Step { Write-Host "  >>  $args" -ForegroundColor Cyan }
function OK   { Write-Host "  OK  $args" -ForegroundColor Green }
function Fail { Write-Host "  ER  $args" -ForegroundColor Red; exit 1 }

function Download-File {
    param([string]$Url, [string]$Dest)
    Write-Host "      $Url" -ForegroundColor DarkGray
    for ($i = 1; $i -le 4; $i++) {
        try {
            Invoke-WebRequest -Uri $Url -OutFile $Dest -UseBasicParsing `
                -Headers @{ "User-Agent" = "vair-collector-build" } -TimeoutSec 300
            return
        } catch {
            if ($i -eq 4) { throw }
            Start-Sleep -Seconds ([Math]::Min(10, $i * 2))
        }
    }
}

# Expected-Sha256 is the pinned hash of a release asset or, for a version that
# is not pinned, the one GitHub lists for it ("" = nothing to check against).
function Expected-Sha256 {
    param([string]$Repo, [string]$Tag, [string]$Asset)
    $key = "$Repo/$Tag/$Asset"
    if ($PinnedSha256.ContainsKey($key)) { return $PinnedSha256[$key] }
    try {
        $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/tags/$Tag" `
            -Headers @{ "User-Agent" = "vair-collector-build" } -TimeoutSec 120
    } catch {
        return ""
    }
    $a = $rel.assets | Where-Object { $_.name -eq $Asset } | Select-Object -First 1
    if (-not $a -or -not $a.digest -or -not $a.digest.StartsWith("sha256:")) { return "" }
    return $a.digest.Substring(7)
}

function Fetch-Verified {
    param([string]$Repo, [string]$Tag, [string]$Asset, [string]$Dest)
    $want = Expected-Sha256 $Repo $Tag $Asset
    if (-not $want) { Fail "no SHA-256 to check $Asset ($Repo $Tag) against - pin it in this script" }
    Download-File "https://github.com/$Repo/releases/download/$Tag/$Asset" $Dest
    $got = (Get-FileHash -Algorithm SHA256 -Path $Dest).Hash.ToLowerInvariant()
    if ($got -ne $want.ToLowerInvariant()) {
        Remove-Item $Dest -Force
        Fail "$Asset does not match its SHA-256 (expected $want, got $got)"
    }
    OK "$Asset SHA-256 checked"
}

# Replace-Exe swaps the engine in only after the new one is verified, and
# fails clearly when the old one is still running (Windows locks the file).
function Replace-Exe {
    param([string]$From, [string]$To)
    try {
        Copy-Item $From $To -Force
    } catch {
        Fail "can't replace $To - is vair-collector (or the engine) still running? Close it and run again."
    }
}

$tmp = Join-Path $env:TEMP ("vair-collector-engines-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
try {
    if ($Only -ne "singbox") {
        Step "xray-core..."
        if (-not $XrayVersion) { $XrayVersion = $PinnedXray }
        OK "version $XrayVersion"
        $zip = Join-Path $tmp "xray.zip"
        Fetch-Verified "XTLS/Xray-core" $XrayVersion "Xray-windows-64.zip" $zip
        Expand-Archive -Path $zip -DestinationPath (Join-Path $tmp "xray") -Force
        Replace-Exe (Join-Path $tmp "xray\xray.exe") "xray.exe"
        OK "xray.exe"
    }
    if ($Only -ne "xray") {
        Step "sing-box..."
        if (-not $SingboxVersion) { $SingboxVersion = $PinnedSingbox }
        OK "version $SingboxVersion"
        $sbVer = $SingboxVersion.TrimStart("v")
        $zip = Join-Path $tmp "sing-box.zip"
        Fetch-Verified "SagerNet/sing-box" $SingboxVersion "sing-box-$sbVer-windows-amd64.zip" $zip
        Expand-Archive -Path $zip -DestinationPath (Join-Path $tmp "sb") -Force
        $sbExe = Get-ChildItem (Join-Path $tmp "sb") -Recurse -Filter "sing-box.exe" | Select-Object -First 1
        if (-not $sbExe) { Fail "sing-box.exe not found in the downloaded archive" }
        Replace-Exe $sbExe.FullName "sing-box.exe"
        OK "sing-box.exe"
    }
} finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ""
& .\xray.exe version 2>$null | Select-Object -First 1
& .\sing-box.exe version 2>$null | Select-Object -First 1
