# ==============================================================================
# scripts/build-release.ps1
# Armaxcoin Local Multi-Platform Release Packager
# Mirrors .github/workflows/release.yml build & signing specification
# ==============================================================================

[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$OutputDir = "release_assets"
)

$ErrorActionPreference = "Stop"

$root = $PSScriptRoot | Split-Path -Parent
Set-Location $root

if ([string]::IsNullOrWhiteSpace($Version)) {
    $consensusFile = Join-Path $root "core\consensus.go"
    if (Test-Path -LiteralPath $consensusFile) {
        $consensusRaw = Get-Content -Raw -LiteralPath $consensusFile -ErrorAction SilentlyContinue
        if ($consensusRaw -match '(?m)^\s*Version\s*=\s*"([^"]+)"') {
            $Version = "v" + $Matches[1]
        }
    }
    if ([string]::IsNullOrWhiteSpace($Version)) {
        throw "Could not determine default version from core/consensus.go; pass -Version explicitly."
    }
}

function Write-Utf8LFFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string[]]$Lines
    )
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $content = ($Lines -join "`n") + "`n"
    [System.IO.File]::WriteAllText($Path, $content, $utf8NoBom)
}

Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "[*] ARMAXCOIN LOCAL RELEASE BUILDER: $Version" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan

# Ensure output directory is fresh
$outPath = Join-Path $root $OutputDir
if (Test-Path $outPath) {
    Remove-Item -Recurse -Force $outPath
}
New-Item -ItemType Directory -Path $outPath -Force | Out-Null

$targets = @(
    @{ os = "linux";   arch = "amd64"; ext = "";     format = "tar.gz" },
    @{ os = "linux";   arch = "arm64"; ext = "";     format = "tar.gz" },
    @{ os = "windows"; arch = "amd64"; ext = ".exe"; format = "zip"    },
    @{ os = "darwin";  arch = "arm64"; ext = "";     format = "tar.gz" }
)

$archiveList = @()
$prevGOOS = $env:GOOS
$prevGOARCH = $env:GOARCH
$prevCGO = $env:CGO_ENABLED

try {
foreach ($t in $targets) {
    $os = $t.os
    $arch = $t.arch
    $ext = $t.ext
    $pkgBase = "armax-${Version}-${os}-${arch}"
    $tempDist = Join-Path $root "build_temp_${os}_${arch}"

    Write-Host "`n[+] Compiling binaries for target: $os / $arch ..." -ForegroundColor Green

    if (Test-Path $tempDist) { Remove-Item -Recurse -Force $tempDist }
    New-Item -ItemType Directory -Path $tempDist -Force | Out-Null

    try {
    # Copy base documentation and configs
    Copy-Item (Join-Path $root "README.md") $tempDist
    Copy-Item (Join-Path $root "armax.conf.example") $tempDist
    Copy-Item (Join-Path $root "LICENSE") $tempDist

    # Set Go build environment
    $env:CGO_ENABLED = "0"
    $env:GOOS = $os
    $env:GOARCH = $arch

    # Compile core binaries
    Write-Host "    -> armcoind$ext"
    go build -trimpath -ldflags "-s -w -buildid=" -o (Join-Path $tempDist "armcoind$ext") .
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path (Join-Path $tempDist "armcoind$ext"))) { throw "Failed to build armcoind$ext for $os/$arch" }

    Write-Host "    -> armminer$ext"
    go build -trimpath -ldflags "-s -w -buildid=" -o (Join-Path $tempDist "armminer$ext") ./miner
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path (Join-Path $tempDist "armminer$ext"))) { throw "Failed to build armminer$ext for $os/$arch" }

    Write-Host "    -> armsend$ext"
    go build -trimpath -ldflags "-s -w -buildid=" -o (Join-Path $tempDist "armsend$ext") ./cli/armsend
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path (Join-Path $tempDist "armsend$ext"))) { throw "Failed to build armsend$ext for $os/$arch" }

    Write-Host "    -> armwallet$ext"
    go build -trimpath -ldflags "-s -w -buildid=" -o (Join-Path $tempDist "armwallet$ext") ./cli/armwallet
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path (Join-Path $tempDist "armwallet$ext"))) { throw "Failed to build armwallet$ext for $os/$arch" }

    Write-Host "    -> armreconcile$ext"
    go build -trimpath -ldflags "-s -w -buildid=" -o (Join-Path $tempDist "armreconcile$ext") ./cli/armreconcile
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path (Join-Path $tempDist "armreconcile$ext"))) { throw "Failed to build armreconcile$ext for $os/$arch" }

    # Desktop GUI Wallet (Embedded WebView2 Desktop GUI on Windows, Web Desktop GUI on Linux/macOS)
    if ($os -eq "windows" -and $arch -eq "amd64") {
        Write-Host "    -> armgui.exe (Windows Desktop GUI)"
        Copy-Item (Join-Path $root "gui/armgui.exe.manifest") $tempDist -ErrorAction SilentlyContinue
        Copy-Item (Join-Path $root "gui/armax_logo.ico") $tempDist -ErrorAction SilentlyContinue
        go build -trimpath -ldflags "-s -w -H windowsgui -buildid=" -o (Join-Path $tempDist "armgui.exe") ./gui
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path (Join-Path $tempDist "armgui.exe"))) { throw "Failed to build armgui.exe" }

        # Authenticode sign and RFC 3161 timestamp Windows executables over HTTPS if PFX and WINDOWS_PFX_PASSWORD env var are provided
        $pfxFile = Join-Path $root "signing_keys/armax-code-signing.pfx"
        if ((Test-Path $pfxFile) -and (-not [string]::IsNullOrEmpty($env:WINDOWS_PFX_PASSWORD))) {
            Write-Host "    -> Signing and timestamping Windows executables with Authenticode certificate..." -ForegroundColor Cyan
            $pfxPassSec = ConvertTo-SecureString -String $env:WINDOWS_PFX_PASSWORD -Force -AsPlainText
            $signingCert = Get-PfxCertificate -FilePath $pfxFile -Password $pfxPassSec
            $tsaUrls = @("https://timestamp.sectigo.com", "https://timestamp.acs.microsoft.com")
            Get-ChildItem -Path $tempDist -Filter "*.exe" | ForEach-Object {
                $signedOk = $false
                foreach ($tsa in $tsaUrls) {
                    $sigResult = Set-AuthenticodeSignature -FilePath $_.FullName -Certificate $signingCert -HashAlgorithm SHA256 -TimestampServer $tsa -ErrorAction SilentlyContinue
                    if ($sigResult -and $null -ne $sigResult.SignerCertificate -and $null -ne $sigResult.TimeStamperCertificate -and $sigResult.Status -ne "HashMismatch") {
                        $signedOk = $true
                        break
                    }
                }
                if (-not $signedOk) {
                    throw "Authenticode HTTPS signing/timestamping failed for $($_.Name)"
                }
                $verifySig = Get-AuthenticodeSignature -FilePath $_.FullName
                if ($null -eq $verifySig.SignerCertificate -or $null -eq $verifySig.TimeStamperCertificate -or $verifySig.Status -eq "HashMismatch") {
                    throw "Authenticode signature or RFC 3161 timestamp verification failed for $($_.Name)"
                }
            }
        }
    } else {
        Write-Host "    -> armgui (Web Desktop GUI)"
        go build -trimpath -ldflags "-s -w -buildid=" -o (Join-Path $tempDist "armgui$ext") ./gui
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path (Join-Path $tempDist "armgui$ext"))) { throw "Failed to build armgui for $os/$arch" }
    }

    # Generate internal SHA256SUMS with LF line endings and ordinal filename sort for cross-platform sha256sum compatibility
    Write-Host "    -> Generating internal SHA256SUMS..."
    $fileHashes = @()
    $sortedFiles = Get-ChildItem -Path $tempDist -File | Sort-Object { $_.Name } -CaseSensitive
    foreach ($f in $sortedFiles) {
        $h = (Get-FileHash -Path $f.FullName -Algorithm SHA256).Hash.ToLower()
        $fileHashes += "$h  $($f.Name)"
    }
    $internalSums = Join-Path $tempDist "SHA256SUMS"
    Write-Utf8LFFile -Path $internalSums -Lines $fileHashes

    # Compress package (note: official Linux/macOS release tarballs with deterministic metadata and +x bits are produced by .github/workflows/release.yml)
    Write-Host "    -> Packaging into $outPath..." -ForegroundColor Yellow
    if ($t.format -eq "zip") {
        $archivePath = Join-Path $outPath "$pkgBase.zip"
        Compress-Archive -Path "$tempDist\*" -DestinationPath $archivePath -Force
        $archiveList += "$pkgBase.zip"
    } else {
        $archivePath = Join-Path $outPath "$pkgBase.tar.gz"
        tar.exe -czvf $archivePath -C $tempDist .
        if ($LASTEXITCODE -ne 0) { throw "tar.exe failed for $pkgBase.tar.gz" }
        $archiveList += "$pkgBase.tar.gz"
    }
    } finally {
        if (Test-Path $tempDist) { Remove-Item -Recurse -Force $tempDist -ErrorAction SilentlyContinue }
    }
}
} finally {
    $env:GOOS = $prevGOOS
    $env:GOARCH = $prevGOARCH
    $env:CGO_ENABLED = $prevCGO
}

# Generate master SHA256SUMS in release_assets (LF line endings)
Write-Host "`n[+] Generating Master SHA256SUMS in $OutputDir ..." -ForegroundColor Green
$masterHashes = @()
foreach ($archive in ($archiveList | Sort-Object -CaseSensitive)) {
    $targetFile = Join-Path $outPath $archive
    if (Test-Path $targetFile) {
        $h = (Get-FileHash -Path $targetFile -Algorithm SHA256).Hash.ToLower()
        $masterHashes += "$h  $archive"
        Write-Host "    $h  $archive"
    }
}

$masterSumsFile = Join-Path $outPath "SHA256SUMS"
Write-Utf8LFFile -Path $masterSumsFile -Lines $masterHashes

# Copy public PGP key to release_assets
$pubPgpFile = Join-Path $root "scripts/certs/ARMAX-PGP-KEY.asc"
if (Test-Path $pubPgpFile) {
    Copy-Item -Path $pubPgpFile -Destination (Join-Path $outPath "ARMAX-PGP-KEY.asc") -Force
}

Write-Host "`n==================================================" -ForegroundColor Cyan
Write-Host "[OK] All 4 release archives and Master SHA256SUMS created successfully!" -ForegroundColor Green
Write-Host "Location: $outPath" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan
