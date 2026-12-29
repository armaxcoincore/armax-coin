# ==============================================================================
# scripts/verify-release.ps1
# Armaxcoin Release Verification & Dry-Run Test Suite
# ==============================================================================
# Usage:
#   .\scripts\verify-release.ps1 [-BinDir <Path>] [-ExpectedVersion <Version>] [-ChecksumsOnly]
# ==============================================================================

[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$BinDir = ".",
    [Parameter(Position = 1)]
    [string]$ExpectedVersion = "",
    [switch]$ChecksumsOnly
)

$ErrorActionPreference = "Stop"

$repoRoot = $PSScriptRoot | Split-Path -Parent

function Resolve-DefaultExpectedVersion {
    param(
        [Parameter(Mandatory = $true)][string]$RepoRoot
    )
    $consensusFile = Join-Path $RepoRoot "core\consensus.go"
    if (Test-Path -LiteralPath $consensusFile -PathType Leaf) {
        $content = Get-Content -LiteralPath $consensusFile -Raw
        if ($content -match '(?m)^\s*Version\s*=\s*"([^"]+)"') {
            return "v$($matches[1])"
        }
    }
    return ""
}

function Invoke-CliCapture {
    param(
        [Parameter(Mandatory = $true)]$Exe,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [string]$StdinText = $null
    )
    if ($null -ne $StdinText) {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $Exe
        $psi.UseShellExecute = $false
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
        $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
        $quotedArgs = foreach ($arg in $Arguments) {
            if ($arg -match '[\s"]') {
                '"' + ($arg -replace '(\\*)"', '$1$1\"') + '"'
            } else {
                $arg
            }
        }
        $psi.Arguments = ($quotedArgs -join ' ')

        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        try {
            [void]$proc.Start()
            $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
            $stderrTask = $proc.StandardError.ReadToEndAsync()
            $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
            $writer = New-Object System.IO.StreamWriter($proc.StandardInput.BaseStream, $utf8NoBom)
            try {
                $writer.Write($StdinText)
                $writer.Flush()
            } finally {
                $writer.Close()
            }
            $proc.WaitForExit()
            return [pscustomobject]@{
                ExitCode = $proc.ExitCode
                Output   = ($stdoutTask.Result + $stderrTask.Result)
            }
        } finally {
            $proc.Dispose()
        }
    }

    $prevErrPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = (& $Exe @Arguments 2>&1 | Out-String)
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevErrPref
    }
    return [pscustomobject]@{
        ExitCode = $exitCode
        Output   = $output
    }
}

function Invoke-BuildBinary {
    param(
        [Parameter(Mandatory = $true)][string]$OutputPath,
        [Parameter(Mandatory = $true)][string]$Target,
        [string]$ExtraLdflags = ""
    )
    $ldflags = "-s -w -buildid="
    if (-not [string]::IsNullOrWhiteSpace($ExtraLdflags)) {
        $ldflags = "$ldflags $ExtraLdflags"
    }
    & go build -trimpath "-ldflags=$ldflags" -o $OutputPath $Target
    if ($LASTEXITCODE -ne 0) {
        throw "go build failed for $Target (exit $LASTEXITCODE)"
    }
}

function Test-Sha256SumsFile {
    param(
        [Parameter(Mandatory = $true)][string]$Directory,
        [Parameter(Mandatory = $true)][string]$ChecksumFilePath
    )
    $resolvedDir = [System.IO.Path]::GetFullPath($Directory)
    $dirSep = [System.IO.Path]::DirectorySeparatorChar
    $dirPrefix = $resolvedDir.TrimEnd('\', '/') + $dirSep

    $lines = Get-Content -LiteralPath $ChecksumFilePath
    $verifiedCount = 0
    $lineNumber = 0
    foreach ($line in $lines) {
        $lineNumber++
        if ([string]::IsNullOrWhiteSpace($line)) {
            continue
        }
        if ($line -notmatch '^([0-9a-fA-F]{64})[ \t]+\*?(.+)$') {
            throw "Malformed SHA256SUMS entry at line ${lineNumber}: '$line'"
        }
        $expectedHash = $matches[1].ToLowerInvariant()
        $fileName = $matches[2].Trim()

        if ([string]::IsNullOrWhiteSpace($fileName)) {
            throw "Empty filename in SHA256SUMS at line $lineNumber"
        }
        if ([System.IO.Path]::IsPathRooted($fileName) -or $fileName.StartsWith("/") -or $fileName.StartsWith("\") -or ($fileName -match ':')) {
            throw "Unsafe absolute or drive-qualified path in SHA256SUMS at line ${lineNumber}: '$fileName'"
        }
        $segments = $fileName -split '[\\/]'
        if ($segments -contains '..') {
            throw "Path traversal rejected in SHA256SUMS at line ${lineNumber}: '$fileName'"
        }

        $targetPath = [System.IO.Path]::GetFullPath((Join-Path $resolvedDir $fileName))
        if (-not $targetPath.StartsWith($dirPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Resolved path escapes verification directory in SHA256SUMS at line ${lineNumber}: '$fileName'"
        }
        if (-not (Test-Path -LiteralPath $targetPath -PathType Leaf)) {
            throw "Missing file listed in SHA256SUMS at line ${lineNumber}: '$fileName'"
        }

        $actualHash = (Get-FileHash -LiteralPath $targetPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($expectedHash -ne $actualHash) {
            throw "Checksum mismatch for $fileName! Expected $expectedHash, got $actualHash"
        }
        Write-Host "    [OK] $fileName"
        $verifiedCount++
    }

    if ($verifiedCount -eq 0) {
        throw "SHA256SUMS contained zero verifiable entries"
    }
    return $verifiedCount
}

function Test-Sha256SumsSignature {
    param(
        [Parameter(Mandatory = $true)][string]$Directory,
        [Parameter(Mandatory = $true)][string]$ChecksumFilePath,
        [Parameter(Mandatory = $true)][string]$SigFilePath,
        [Parameter(Mandatory = $true)][string]$RepoRoot
    )
    $gpgExe = $null
    $gpgCmd = Get-Command "gpg" -ErrorAction SilentlyContinue
    if ($null -ne $gpgCmd) {
        $gpgExe = $gpgCmd.Source
    } else {
        $gitGpg = Join-Path $env:ProgramFiles "Git\usr\bin\gpg.exe"
        if (Test-Path -LiteralPath $gitGpg) {
            $gpgExe = $gitGpg
        }
    }
    if ([string]::IsNullOrWhiteSpace($gpgExe)) {
        Write-Host "[!] SHA256SUMS.asc present but gpg is not installed; skipping PGP signature verification." -ForegroundColor Yellow
        return
    }

    $keyCandidates = @(
        (Join-Path $Directory "ARMAX-PGP-KEY.asc"),
        (Join-Path $RepoRoot "release_assets\ARMAX-PGP-KEY.asc"),
        (Join-Path $RepoRoot "scripts\certs\ARMAX-PGP-KEY.asc")
    )
    $pubKeyFile = $null
    foreach ($cand in $keyCandidates) {
        if (Test-Path -LiteralPath $cand -PathType Leaf) {
            $pubKeyFile = $cand
            break
        }
    }
    if ($null -eq $pubKeyFile) {
        throw "SHA256SUMS.asc present but ARMAX-PGP-KEY.asc was not found"
    }

    Write-Host "[+] Verifying SHA256SUMS.asc with clean keyring ($pubKeyFile)..." -ForegroundColor Green
    $shortId = [Guid]::NewGuid().ToString("N").Substring(0, 8)
    $verifyGpgHome = Join-Path ([System.IO.Path]::GetTempPath()) ("axvfy_" + $shortId)
    New-Item -ItemType Directory -Path $verifyGpgHome -Force | Out-Null
    try {
        $importRes = Invoke-CliCapture -Exe $gpgExe -Arguments @("--homedir", $verifyGpgHome, "--batch", "--import", $pubKeyFile)
        if ($importRes.ExitCode -ne 0) {
            throw "gpg --import failed (exit $($importRes.ExitCode)): $($importRes.Output)"
        }
        $verifyRes = Invoke-CliCapture -Exe $gpgExe -Arguments @("--homedir", $verifyGpgHome, "--batch", "--verify", $SigFilePath, $ChecksumFilePath)
        if ($verifyRes.ExitCode -ne 0) {
            throw "PGP signature verification failed for SHA256SUMS.asc (exit $($verifyRes.ExitCode)): $($verifyRes.Output)"
        }
        Write-Host "    [OK] SHA256SUMS.asc PGP signature verified"
    } finally {
        $gpgConf = Join-Path (Split-Path $gpgExe -Parent) "gpgconf.exe"
        if (Test-Path -LiteralPath $gpgConf) {
            $null = Invoke-CliCapture -Exe $gpgConf -Arguments @("--homedir", $verifyGpgHome, "--kill", "gpg-agent")
        }
        Remove-Item -LiteralPath $verifyGpgHome -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "[*] ARMAXCOIN - RELEASE VERIFICATION & DRY-RUN" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "Binary Directory: $BinDir"

# Resolve absolute path
$BinDir = (Resolve-Path -LiteralPath $BinDir).Path

# 1. Verify Checksums and PGP signature first (fail-closed) if SHA256SUMS exists
$checksumFile = Join-Path $BinDir "SHA256SUMS"
$checksumSigFile = Join-Path $BinDir "SHA256SUMS.asc"
if (Test-Path -LiteralPath $checksumFile -PathType Leaf) {
    Write-Host "[+] Verifying SHA256SUMS..." -ForegroundColor Green
    $verifiedFiles = Test-Sha256SumsFile -Directory $BinDir -ChecksumFilePath $checksumFile
    Write-Host "[OK] SHA256SUMS verification passed ($verifiedFiles file(s) verified)."
    if (Test-Path -LiteralPath $checksumSigFile -PathType Leaf) {
        Test-Sha256SumsSignature -Directory $BinDir -ChecksumFilePath $checksumFile -SigFilePath $checksumSigFile -RepoRoot $repoRoot
    }
} elseif ($ChecksumsOnly) {
    throw "SHA256SUMS not found in $BinDir"
} else {
    Write-Host "[i] No SHA256SUMS file present in $BinDir. Skipping checksum file verification." -ForegroundColor Yellow
}

if ($ChecksumsOnly) {
    return
}

if ([string]::IsNullOrWhiteSpace($ExpectedVersion)) {
    $ExpectedVersion = Resolve-DefaultExpectedVersion -RepoRoot $repoRoot
    if ([string]::IsNullOrWhiteSpace($ExpectedVersion)) {
        throw "Could not determine default ExpectedVersion from core/consensus.go; specify -ExpectedVersion explicitly"
    }
}
Write-Host "Expected Version: $ExpectedVersion"

# Define binary names
$ext = ".exe"
$armcoind = Join-Path $BinDir "armcoind$ext"
$armminer = Join-Path $BinDir "armminer$ext"
$armsend = Join-Path $BinDir "armsend$ext"
$armwallet = Join-Path $BinDir "armwallet$ext"
$armgui = Join-Path $BinDir "armgui$ext"
$armreconcile = Join-Path $BinDir "armreconcile$ext"

# If binaries are not pre-built in BinDir, build them now
if (-not (Test-Path -LiteralPath $armcoind -PathType Leaf)) {
    Write-Host "[!] Pre-compiled armcoind not found in $BinDir. Compiling for test..." -ForegroundColor Yellow
    Invoke-BuildBinary -OutputPath $armcoind -Target "main.go"
    Invoke-BuildBinary -OutputPath $armminer -Target "./miner"
    Invoke-BuildBinary -OutputPath $armsend -Target "./cli/armsend"
    Invoke-BuildBinary -OutputPath $armwallet -Target "./cli/armwallet"
    Invoke-BuildBinary -OutputPath $armreconcile -Target "./cli/armreconcile"
    if (Test-Path -LiteralPath "gui" -PathType Container) {
        Invoke-BuildBinary -OutputPath $armgui -Target "./gui" -ExtraLdflags "-H windowsgui"
    }
}

# 2. Verify '<bin> -version' across CLI binaries and check Authenticode integrity / GUI binary presence
Write-Host "[+] Verifying -version output across CLI binaries..." -ForegroundColor Green
$binsToTest = @($armcoind, $armminer, $armsend, $armwallet, $armreconcile)

foreach ($b in $binsToTest) {
    $bName = Split-Path $b -Leaf
    if (-not (Test-Path -LiteralPath $b -PathType Leaf)) {
        throw "Required binary not found: $b"
    }
    $sig = Get-AuthenticodeSignature -LiteralPath $b
    if ($sig.Status -eq "HashMismatch") {
        throw "Authenticode hash mismatch for $bName ($($sig.StatusMessage))"
    }
    $verRes = Invoke-CliCapture -Exe $b -Arguments @("-version")
    $out = $verRes.Output
    if ($verRes.ExitCode -ne 0 -or -not ($out -match [regex]::Escape($ExpectedVersion))) {
        throw "Failed version check for $bName (expected $ExpectedVersion, exit: $($verRes.ExitCode), output: $out)"
    }
    Write-Host "    [OK] $bName : $($out.Trim())"
}

if (Test-Path -LiteralPath $armgui -PathType Leaf) {
    $guiInfo = Get-Item -LiteralPath $armgui
    if ($guiInfo.Length -le 0) {
        throw "Failed binary check for $(Split-Path $armgui -Leaf): zero-byte executable"
    }
    $guiSig = Get-AuthenticodeSignature -LiteralPath $armgui
    if ($guiSig.Status -eq "HashMismatch") {
        throw "Authenticode hash mismatch for $(Split-Path $armgui -Leaf) ($($guiSig.StatusMessage))"
    }
    Write-Host "    [OK] $(Split-Path $armgui -Leaf) : present ($($guiInfo.Length) bytes, windowsgui subsystem)"
}

# 3. Setup temporary testnet isolated environment
$testId = [Guid]::NewGuid().ToString('N')
$systemTemp = [System.IO.Path]::GetTempPath()
$tempDir = Join-Path $systemTemp "armax_verify_$testId"
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
Write-Host "[+] Isolated test data directory: $tempDir" -ForegroundColor Green

$prevDataDir = $env:ARMX_DATA_DIR
$prevWalletPass = $env:ARMX_WALLET_PASSPHRASE
$env:ARMX_DATA_DIR = $tempDir
$env:ARMX_WALLET_PASSPHRASE = "StrongReleaseVerificationPassphrase123!"

$rpcPort = "19433"
$p2pPort = "19435"

$walletAFile = Join-Path $tempDir "wallet_a.json"
$walletARestoreFile = Join-Path $tempDir "wallet_a_restored.json"
$walletBFile = Join-Path $tempDir "wallet_b.json"
$daemonProc = $null

try {
    # 4. Start node daemon in background on custom ports (strictly isolated, no seeds)
    Write-Host "[+] Launching testnet node daemon (isolated verification window)..." -ForegroundColor Green
    $daemonProc = Start-Process -FilePath $armcoind `
        -ArgumentList "-network", "testnet", "-rpcport", $rpcPort, "-p2pport", $p2pPort, "-noseeds" `
        -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $tempDir "node.log") `
        -RedirectStandardError (Join-Path $tempDir "node_err.log")

    # Wait for node RPC readiness
    $statsUrl = "http://127.0.0.1:$rpcPort/stats"
    $statsResp = $null
    for ($attempt = 0; $attempt -lt 20; $attempt++) {
        if ($daemonProc.HasExited) {
            $logContent = Get-Content (Join-Path $tempDir "node.log") -Raw -ErrorAction SilentlyContinue
            $errContent = Get-Content (Join-Path $tempDir "node_err.log") -Raw -ErrorAction SilentlyContinue
            throw "Node daemon exited unexpectedly! STDOUT: $logContent | STDERR: $errContent"
        }
        try {
            $statsResp = Invoke-RestMethod -Uri $statsUrl -Method Get -TimeoutSec 2
            break
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }
    if ($null -eq $statsResp) {
        throw "Node daemon RPC endpoint did not become ready on port $rpcPort"
    }
    Write-Host "[OK] Node daemon running (PID: $($daemonProc.Id)) on RPC port $rpcPort"

    # 5. Create Wallet A with passphrase from environment
    Write-Host "[+] Creating Wallet A from environment passphrase..." -ForegroundColor Green
    $createRes = Invoke-CliCapture -Exe $armwallet -Arguments @("-network", "testnet", "-create", "-file", $walletAFile)
    $createOutput = $createRes.Output
    if ($createRes.ExitCode -ne 0) {
        throw "Wallet A creation failed: $createOutput"
    }

    $walletAData = Get-Content -LiteralPath $walletAFile -Raw | ConvertFrom-Json
    $addressA = $walletAData.address
    if ([string]::IsNullOrWhiteSpace($addressA)) {
        throw "Wallet A keystore is missing address"
    }
    Write-Host "[OK] Wallet A created with address: $addressA"

    # Extract 24-word mnemonic from creation output (fail hard if extraction fails)
    $mnemonicWords = @()
    $lines = $createOutput -split "`r?`n"
    foreach ($line in $lines) {
        $cleaned = $line.Trim().Trim('"')
        if ($cleaned -match '^([a-z]+(?:\s+[a-z]+){23})$') {
            $mnemonicWords = $matches[1] -split "\s+"
            break
        }
    }
    if ($mnemonicWords.Count -ne 24) {
        throw "Failed to extract 24-word recovery phrase from armwallet -create output"
    }

    $mnemonicStr = $mnemonicWords -join " "
    Write-Host "[+] Restoring wallet from 24-word mnemonic phrase via stdin..." -ForegroundColor Green
    $restoreRes = Invoke-CliCapture `
        -Exe $armwallet `
        -Arguments @("-network", "testnet", "-restore-interactive", "-file", $walletARestoreFile) `
        -StdinText ($mnemonicStr + "`n")
    if ($restoreRes.ExitCode -ne 0) {
        throw "Wallet restoration failed (exit $($restoreRes.ExitCode)): $($restoreRes.Output)"
    }
    $walletARestoreData = Get-Content -LiteralPath $walletARestoreFile -Raw | ConvertFrom-Json
    $addressARestored = $walletARestoreData.address
    if ($addressA -ne $addressARestored) {
        throw "Restored address mismatch! Expected: $addressA, Got: $addressARestored"
    }
    Write-Host "[OK] Address match verified! Mnemonic recovery is 100% deterministic."

    # 6. Create Wallet B
    Write-Host "[+] Creating Wallet B..." -ForegroundColor Green
    $walletBRes = Invoke-CliCapture -Exe $armwallet -Arguments @("-network", "testnet", "-create", "-file", $walletBFile)
    if ($walletBRes.ExitCode -ne 0) {
        throw "Wallet B creation failed (exit $($walletBRes.ExitCode)): $($walletBRes.Output)"
    }
    $walletBData = Get-Content -LiteralPath $walletBFile -Raw | ConvertFrom-Json
    $addressB = $walletBData.address
    if ([string]::IsNullOrWhiteSpace($addressB)) {
        throw "Wallet B keystore is missing address"
    }
    Write-Host "[OK] Wallet B created with address: $addressB"

    # 7. Report verified node /stats response
    Write-Host "[OK] Node stats responsive (Height: $($statsResp.height), Supply: $($statsResp.circulating_supply) tARMX)"

    # 8. Send transaction test (1.00000000 tARMX + 0.00100000 tARMX fee in Armoids, non-interactive -yes)
    Write-Host "[+] Testing transaction creation and sending between wallets..." -ForegroundColor Green
    # In testnet with no mined balance, sending validates fee, keystore unlock, and daemon communication.
    $sendRes = Invoke-CliCapture -Exe $armsend -Arguments @(
        "-network", "testnet",
        "-daemon", "http://127.0.0.1:$rpcPort",
        "-wallet", $walletAFile,
        "-to", $addressB,
        "-amount-armoids", "100000000",
        "-fee-armoids", "100000",
        "-yes"
    )
    $sendOut = $sendRes.Output
    if ($sendRes.ExitCode -ne 0 -and -not ($sendOut -match "Insufficient balance")) {
        throw "armsend failed unexpectedly (exit $($sendRes.ExitCode)): $sendOut"
    }
    Write-Host "[OK] armsend executed and communicated with testnet node successfully."

    # 9. Test balance query
    Write-Host "[+] Querying balance via armwallet CLI..." -ForegroundColor Green
    $balRes = Invoke-CliCapture -Exe $armwallet -Arguments @("-network", "testnet", "-daemon", "http://127.0.0.1:$rpcPort", "-balance", $addressA)
    $balOut = $balRes.Output
    if ($balRes.ExitCode -ne 0) {
        throw "Balance query failed (exit $($balRes.ExitCode)): $balOut"
    }
    Write-Host "[OK] Balance query executed: $($balOut.Trim())"

    Write-Host "==================================================" -ForegroundColor Cyan
    Write-Host "[OK] ALL RELEASE VERIFICATION CHECKS PASSED!" -ForegroundColor Cyan
    Write-Host "==================================================" -ForegroundColor Cyan
} finally {
    # Clean shutdown of daemon
    if ($daemonProc -and -not $daemonProc.HasExited) {
        Write-Host "[+] Stopping testnet node daemon (PID: $($daemonProc.Id))..."
        Stop-Process -Id $daemonProc.Id -Force -ErrorAction SilentlyContinue
    }
    $env:ARMX_DATA_DIR = $prevDataDir
    $env:ARMX_WALLET_PASSPHRASE = $prevWalletPass
    # Clean up temp data directory
    if (Test-Path -LiteralPath $tempDir) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
