$ErrorActionPreference = "Stop"

# ==================================================
# ARMAXCOIN CROSS-COMPILATION SCRIPT
# Targets:
#   Windows AMD64
#   Linux AMD64
#   Linux ARM64
#   macOS ARM64
# ==================================================

# Ensure script runs from repository root
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

# Refresh PATH if Go was recently installed
if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    $machinePath = [System.Environment]::GetEnvironmentVariable("Path", "Machine")
    $userPath = [System.Environment]::GetEnvironmentVariable("Path", "User")
    $env:Path = "$machinePath;$userPath"
}

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    if (Test-Path "C:\Program Files\Go\bin\go.exe") {
        $env:Path += ";C:\Program Files\Go\bin"
    } else {
        throw "Go compiler not found. Install Go and add it to PATH."
    }
}

$GoExe = (Get-Command go).Source

Write-Host ""
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host " ARMAXCOIN CROSS-COMPILATION" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan

# Verify Go module
if (-not (Test-Path ".\go.mod")) {
    throw "go.mod not found. Run this script from the repository root."
}

Write-Host "[+] Go version:"
& $GoExe version

# Build output directories
$BuildRoot = Join-Path $RepoRoot "build"

$Targets = @(
    @{
        Name = "windows-amd64"
        GOOS = "windows"
        GOARCH = "amd64"
        Extension = ".exe"
        GUI = $true
    },
    @{
        Name = "linux-amd64"
        GOOS = "linux"
        GOARCH = "amd64"
        Extension = ""
        GUI = $false
    },
    @{
        Name = "linux-arm64"
        GOOS = "linux"
        GOARCH = "arm64"
        Extension = ""
        GUI = $false
    },
    @{
        Name = "darwin-arm64"
        GOOS = "darwin"
        GOARCH = "arm64"
        Extension = ""
        GUI = $false
    }
)

# Applications to compile
$Programs = @(
    @{
        Name = "armcoind"
        Source = "."
        GUI = $false
    },
    @{
        Name = "armminer"
        Source = "./miner"
        GUI = $false
    },
    @{
        Name = "armsend"
        Source = "./cli/armsend"
        GUI = $false
    },
    @{
        Name = "armwallet"
        Source = "./cli/armwallet"
        GUI = $false
    },
    @{
        Name = "armreconcile"
        Source = "./cli/armreconcile"
        GUI = $false
    },
    @{
        Name = "armgui"
        Source = "./gui"
        GUI = $true
    }
)

# Create output root
New-Item -ItemType Directory -Force -Path $BuildRoot | Out-Null

# Optional Authenticode certificate discovery for Windows targets
$SigningCert = $null
$PfxPath = Join-Path $RepoRoot "signing_keys\armax-code-signing.pfx"
if ((Test-Path $PfxPath) -and -not [string]::IsNullOrWhiteSpace($env:WINDOWS_PFX_PASSWORD)) {
    try {
        $SigningCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
            $PfxPath,
            $env:WINDOWS_PFX_PASSWORD,
            [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
        )
        Write-Host "[+] Loaded Authenticode certificate from signing_keys\armax-code-signing.pfx" -ForegroundColor Green
    } catch {
        Write-Host "[!] Could not load PFX certificate: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}
if (-not $SigningCert) {
    $SigningCert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -like "*ARMAX*" } |
        Select-Object -First 1
    if ($SigningCert) {
        Write-Host "[+] Found Authenticode certificate in Cert:\CurrentUser\My ($($SigningCert.Thumbprint))" -ForegroundColor Green
    }
}

$Failures = @()
$SuccessCount = 0
$TotalBuilds = $Targets.Count * $Programs.Count
$CurrentBuild = 0

foreach ($Target in $Targets) {
    $OutputDir = Join-Path $BuildRoot $Target.Name

    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

    Write-Host ""
    Write-Host "==================================================" -ForegroundColor Cyan
    Write-Host " TARGET: $($Target.GOOS)/$($Target.GOARCH)" -ForegroundColor Cyan
    Write-Host " OUTPUT: $OutputDir" -ForegroundColor Cyan
    Write-Host "==================================================" -ForegroundColor Cyan

    foreach ($Program in $Programs) {
        $CurrentBuild++

        $FileName = $Program.Name + $Target.Extension
        $OutputFile = Join-Path $OutputDir $FileName

        Write-Host ""
        Write-Host "[$CurrentBuild/$TotalBuilds] Building $FileName ..." -ForegroundColor Yellow

        # Always pass -trimpath and clear -buildid= for reproducible, path-redacted binaries.
        # On local Windows builds, avoid stripping symbol tables (-s -w) to reduce Defender ML false positives.
        $BuildArgs = @("build", "-trimpath")
        if ($Target.GOOS -eq "windows") {
            if ($Program.GUI) {
                $BuildArgs += "-ldflags=-H=windowsgui -buildid="
            } else {
                $BuildArgs += "-ldflags=-buildid="
            }
        } else {
            $BuildArgs += "-ldflags=-s -w -buildid="
        }
        $BuildArgs += @("-o", $OutputFile, $Program.Source)

        # CGO is disabled for portable pure-Go cross-compilation.
        $PreviousGOOS = $env:GOOS
        $PreviousGOARCH = $env:GOARCH
        $PreviousCGO = $env:CGO_ENABLED

        try {
            $env:GOOS = $Target.GOOS
            $env:GOARCH = $Target.GOARCH
            $env:CGO_ENABLED = "0"

            & $GoExe @BuildArgs

            if ($LASTEXITCODE -ne 0) {
                throw "go build failed with exit code $LASTEXITCODE"
            }

            if (-not (Test-Path $OutputFile)) {
                throw "Build command succeeded but output file was not found: $OutputFile"
            }

            if ($Target.GOOS -eq "windows" -and $SigningCert) {
                $tsaUrls = @("https://timestamp.sectigo.com", "https://timestamp.acs.microsoft.com")
                $signedOk = $false
                foreach ($tsa in $tsaUrls) {
                    $sig = Set-AuthenticodeSignature -FilePath $OutputFile -Certificate $SigningCert -HashAlgorithm SHA256 -TimestampServer $tsa -ErrorAction SilentlyContinue
                    if ($sig -and $null -ne $sig.SignerCertificate -and $null -ne $sig.TimeStamperCertificate -and $sig.Status -ne "HashMismatch") {
                        $signedOk = $true
                        break
                    }
                }
                if (-not $signedOk) {
                    throw "Authenticode signing with HTTPS RFC 3161 timestamp failed for $FileName"
                }
            }

            $SizeMB = [math]::Round(
                (Get-Item $OutputFile).Length / 1MB, 2
            )

            Write-Host "[OK] $FileName ($SizeMB MB)" -ForegroundColor Green
            $SuccessCount++
        }
        catch {
            $Failures += "$($Target.Name)/$FileName : $($_.Exception.Message)"
            Write-Host "[FAIL] $FileName : $($_.Exception.Message)" -ForegroundColor Red
        }
        finally {
            $env:GOOS = $PreviousGOOS
            $env:GOARCH = $PreviousGOARCH
            $env:CGO_ENABLED = $PreviousCGO
        }
    }
}

Write-Host ""
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host " BUILD SUMMARY" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "Successful: $SuccessCount / $TotalBuilds"
Write-Host "Output:     $BuildRoot"

if ($Failures.Count -gt 0) {
    Write-Host ""
    Write-Host "FAILED BUILDS:" -ForegroundColor Red

    foreach ($Failure in $Failures) {
        Write-Host " - $Failure" -ForegroundColor Red
    }

    throw "$($Failures.Count) build(s) failed. See errors above."
}

Write-Host ""
Write-Host "[OK] ALL BINARIES COMPILED SUCCESSFULLY!" -ForegroundColor Green
