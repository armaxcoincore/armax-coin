$ErrorActionPreference = "Stop"

# Refresh PATH if Go was recently installed
if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    $env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")
}

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    if (Test-Path "C:\Program Files\Go\bin\go.exe") {
        $env:Path += ";C:\Program Files\Go\bin"
    } else {
        Write-Error "Go compiler (go.exe) not found! Please ensure Go is installed and added to PATH."
        exit 1
    }
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
$PrevCGO = $env:CGO_ENABLED
Push-Location $RepoRoot
try {
$env:CGO_ENABLED = "0"
$BinDir = Join-Path $RepoRoot "bin"
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

Write-Host "=================================================="
Write-Host "[*] COMPILING ARMAXCOIN (ARMX) ECOSYSTEM (WINDOWS)"
Write-Host "=================================================="

# Always pass -trimpath and clear -buildid= so local build paths are not embedded.
# On local Windows dev builds, avoid stripping PE symbol tables (-s -w) to reduce Defender ML false positives.

Write-Host "[+] Compiling Daemon Node (bin/armcoind.exe)..."
go build -trimpath -ldflags="-buildid=" -o (Join-Path $BinDir "armcoind.exe") .
if ($LASTEXITCODE -ne 0) { throw "Failed to build armcoind.exe" }

Write-Host "[+] Compiling CPU Miner (bin/armminer.exe)..."
go build -trimpath -ldflags="-buildid=" -o (Join-Path $BinDir "armminer.exe") ./miner
if ($LASTEXITCODE -ne 0) { throw "Failed to build armminer.exe" }

Write-Host "[+] Compiling Transaction Sender CLI (bin/armsend.exe)..."
go build -trimpath -ldflags="-buildid=" -o (Join-Path $BinDir "armsend.exe") ./cli/armsend
if ($LASTEXITCODE -ne 0) { throw "Failed to build armsend.exe" }

Write-Host "[+] Compiling Wallet Manager CLI (bin/armwallet.exe)..."
go build -trimpath -ldflags="-buildid=" -o (Join-Path $BinDir "armwallet.exe") ./cli/armwallet
if ($LASTEXITCODE -ne 0) { throw "Failed to build armwallet.exe" }

Write-Host "[+] Compiling Desktop GUI Wallet & Node (bin/armgui.exe)..."
go build -trimpath -ldflags="-H=windowsgui -buildid=" -o (Join-Path $BinDir "armgui.exe") ./gui
if ($LASTEXITCODE -ne 0) { throw "Failed to build armgui.exe" }

Write-Host "[+] Compiling Migration Reconciler CLI (bin/armreconcile.exe)..."
go build -trimpath -ldflags="-buildid=" -o (Join-Path $BinDir "armreconcile.exe") ./cli/armreconcile
if ($LASTEXITCODE -ne 0) { throw "Failed to build armreconcile.exe" }

# Optional Authenticode signing if local code-signing certificate is available
$SigningCert = $null
$PfxPath = Join-Path $RepoRoot "signing_keys\armax-code-signing.pfx"
if ((Test-Path $PfxPath) -and -not [string]::IsNullOrWhiteSpace($env:WINDOWS_PFX_PASSWORD)) {
    try {
        $SigningCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
            $PfxPath,
            $env:WINDOWS_PFX_PASSWORD,
            [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
        )
    } catch {
        Write-Host "[!] Could not load PFX certificate: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}
if (-not $SigningCert) {
    $SigningCert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -like "*ARMAX*" } |
        Select-Object -First 1
}

if ($SigningCert) {
    Write-Host "[+] Signing Windows binaries with Authenticode ($($SigningCert.Thumbprint))..." -ForegroundColor Cyan
    $tsaUrls = @("https://timestamp.sectigo.com", "https://timestamp.acs.microsoft.com")
    foreach ($Exe in @("armcoind.exe", "armminer.exe", "armsend.exe", "armwallet.exe", "armgui.exe", "armreconcile.exe")) {
        $ExePath = Join-Path $BinDir $Exe
        if (Test-Path $ExePath) {
            $signedOk = $false
            foreach ($tsa in $tsaUrls) {
                $sig = Set-AuthenticodeSignature -FilePath $ExePath -Certificate $SigningCert -HashAlgorithm SHA256 -TimestampServer $tsa -ErrorAction SilentlyContinue
                if ($sig -and $null -ne $sig.SignerCertificate -and $null -ne $sig.TimeStamperCertificate -and $sig.Status -ne "HashMismatch") {
                    $signedOk = $true
                    break
                }
            }
            if (-not $signedOk) {
                throw "Authenticode HTTPS signing/timestamping failed for $Exe"
            }
        }
    }
}

Write-Host "=================================================="
Write-Host "[OK] ALL WINDOWS BINARIES SUCCESSFULLY COMPILED!"
Write-Host "=================================================="
} finally {
    $env:CGO_ENABLED = $PrevCGO
    Pop-Location
}
