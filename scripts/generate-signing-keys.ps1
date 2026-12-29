# ==============================================================================
# scripts/generate-signing-keys.ps1
# Generates 1-Year Windows Authenticode (.pfx/.cer) & GPG Release Signing Keys
# Publisher: Armaxcoin Core <dev@armax-coin.cloud>
#
# SECURITY NOTES:
# - Never writes passphrases or GPG batch specs containing passphrases to disk.
# - Never passes passphrases via process command-line arguments (--passphrase).
# - Restricts signing_keys/ NTFS ACL to the active Windows user account only.
# - Never prints private key material to stdout, stderr, or logs.
# - Displays generated passphrases ONCE in an interactive terminal session only,
#   instructing the operator to store them immediately in a password manager.
# - Generates a GPG revocation certificate at signing_keys/gpg-revocation.asc.
# ==============================================================================
# Usage (run manually in an interactive PowerShell terminal):
#   .\scripts\generate-signing-keys.ps1
# ==============================================================================

[CmdletBinding()]
param(
    [string]$PublisherName = "Armaxcoin Core",
    [string]$PublisherEmail = "dev@armax-coin.cloud",
    [int]$ValidityYears = 1,
    [string]$SecretDir = "",
    [string]$PublicCertDir = "",
    [switch]$NonInteractiveTest
)

$ErrorActionPreference = "Stop"

if ($PublisherName -match '[\r\n]' -or [string]::IsNullOrWhiteSpace($PublisherName)) {
    throw "PublisherName must be non-empty and single-line"
}
if ($PublisherEmail -match '[\r\n]' -or [string]::IsNullOrWhiteSpace($PublisherEmail)) {
    throw "PublisherEmail must be non-empty and single-line"
}
if ($ValidityYears -le 0) {
    throw "ValidityYears must be positive"
}

function Set-OwnerOnlyDirectoryAcl {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    # Disable inheritance and drop inherited ACEs so only the active user has access.
    $acl.SetAccessRuleProtection($true, $false)
    $currentUserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $accessRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $currentUserSid,
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow
    )
    $acl.AddAccessRule($accessRule)
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Invoke-ProcessWithStdin {
    param(
        [Parameter(Mandatory = $true)][string]$Executable,
        [Parameter(Mandatory = $true)][string[]]$ArgList,
        [Parameter(Mandatory = $true)][string]$WorkingDirectory,
        [string]$StdinText = $null
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Executable
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

    $quotedArgs = foreach ($arg in $ArgList) {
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
            if ($null -ne $StdinText) {
                $writer.Write($StdinText)
            }
            $writer.Flush()
        } finally {
            $writer.Close()
        }

        $proc.WaitForExit()
        return [pscustomobject]@{
            ExitCode = $proc.ExitCode
            StdOut   = $stdoutTask.Result
            StdErr   = $stderrTask.Result
        }
    } finally {
        $proc.Dispose()
    }
}

$root = $PSScriptRoot | Split-Path -Parent
if ([string]::IsNullOrWhiteSpace($SecretDir)) {
    $SecretDir = Join-Path $root "signing_keys"
}
if ([string]::IsNullOrWhiteSpace($PublicCertDir)) {
    $PublicCertDir = Join-Path $root "scripts\certs"
}

New-Item -ItemType Directory -Path $SecretDir -Force | Out-Null
# Restrict NTFS ACL on signing_keys/ before writing any private key material.
Set-OwnerOnlyDirectoryAcl -Path $SecretDir
New-Item -ItemType Directory -Path $PublicCertDir -Force | Out-Null

Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host " ARMAXCOIN RELEASE SIGNING KEY GENERATOR ($ValidityYears-Year Validity)" -ForegroundColor Cyan
Write-Host " Publisher : $PublisherName <$PublisherEmail>" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan

$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rngBytes = New-Object byte[] 24
$rngGpgBytes = New-Object byte[] 24
$pfxPasswordPlain = $null
$pfxPasswordSecure = $null
$gpgPassPlain = ""
$gpgFingerprint = ""
$certThumbprint = $null
$tempGpgHome = $null
$gpgExe = $null
$batchSpec = $null
$privArmor = $null
$pfxBase64 = $null

try {
    # 1. Generate random password for Windows Authenticode PFX (in memory only)
    $rng.GetBytes($rngBytes)
    $pfxPasswordPlain = [Convert]::ToBase64String($rngBytes).Replace("+", "A").Replace("/", "B").Replace("=", "")
    $pfxPasswordSecure = ConvertTo-SecureString -String $pfxPasswordPlain -Force -AsPlainText

    # 2. Generate 1-Year Self-Signed Code Signing Certificate
    $notBefore = (Get-Date).AddMinutes(-5)
    $notAfter = (Get-Date).AddYears($ValidityYears)
    $subject = "CN=$PublisherName, O=$PublisherName, E=$PublisherEmail"

    Write-Host "`n[+] Generating Windows Authenticode Code Signing Certificate..." -ForegroundColor Green
    $cert = New-SelfSignedCertificate `
        -Subject $subject `
        -Type CodeSigningCert `
        -KeySpec Signature `
        -KeyUsage DigitalSignature `
        -KeyAlgorithm RSA `
        -KeyLength 3072 `
        -HashAlgorithm SHA256 `
        -NotBefore $notBefore `
        -NotAfter $notAfter `
        -CertStoreLocation "Cert:\CurrentUser\My"
    $certThumbprint = $cert.Thumbprint

    $pfxPath = Join-Path $SecretDir "armax-code-signing.pfx"
    $cerSecretPath = Join-Path $SecretDir "armax-code-signing.cer"
    $cerPublicPath = Join-Path $PublicCertDir "armax-code-signing.cer"

    Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $pfxPasswordSecure | Out-Null
    Export-Certificate -Cert $cert -FilePath $cerSecretPath | Out-Null
    Copy-Item -LiteralPath $cerSecretPath -Destination $cerPublicPath -Force

    # Remove private key from local Windows CertStore immediately after exporting to PFX
    Remove-Item -LiteralPath "Cert:\CurrentUser\My\$certThumbprint" -Force -ErrorAction SilentlyContinue
    $certThumbprint = $null

    $pfxBytes = [System.IO.File]::ReadAllBytes($pfxPath)
    try {
        $pfxBase64 = [Convert]::ToBase64String($pfxBytes)
    } finally {
        [Array]::Clear($pfxBytes, 0, $pfxBytes.Length)
    }
    [System.IO.File]::WriteAllText((Join-Path $SecretDir "WINDOWS_PFX_BASE64.txt"), $pfxBase64)

    Write-Host "    [OK] Thumbprint : $($cert.Thumbprint)"
    Write-Host "    [OK] Expires    : $($notAfter.ToString('yyyy-MM-dd HH:mm:ss'))"
    Write-Host "    [OK] Public CER : $cerPublicPath"
    Write-Host "    [OK] Secret PFX : $pfxPath (encrypted)"

    # 3. Generate 1-Year GPG Keypair & Revocation Certificate
    $gpgCmd = Get-Command "gpg" -ErrorAction SilentlyContinue
    if ($null -ne $gpgCmd) {
        $gpgExe = $gpgCmd.Source
    } else {
        $gitGpg = Join-Path $env:ProgramFiles "Git\usr\bin\gpg.exe"
        if (Test-Path -LiteralPath $gitGpg) {
            $gpgExe = $gitGpg
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($gpgExe)) {
        Write-Host "`n[+] Generating 1-Year GPG Release Signing Keypair & Revocation Certificate..." -ForegroundColor Green
        $rng.GetBytes($rngGpgBytes)
        $gpgPassPlain = [Convert]::ToBase64String($rngGpgBytes).Replace("+", "X").Replace("/", "Y").Replace("=", "")

        # Use a short user-only temp GNUPGHOME so gpg-agent Unix domain sockets stay well below
        # the 108-byte sun_path limit on Windows even when SecretDir is deeply nested.
        $shortId = [Guid]::NewGuid().ToString("N").Substring(0, 8)
        $tempGpgHome = Join-Path ([System.IO.Path]::GetTempPath()) ("axgpg_" + $shortId)
        New-Item -ItemType Directory -Path $tempGpgHome -Force | Out-Null
        Set-OwnerOnlyDirectoryAcl -Path $tempGpgHome

        # Stream the batch specification directly over stdin; never write keygen.batch to disk.
        $batchSpec = @(
            "Key-Type: RSA"
            "Key-Length: 3072"
            "Subkey-Type: RSA"
            "Subkey-Length: 3072"
            "Name-Real: $PublisherName"
            "Name-Email: $PublisherEmail"
            "Expire-Date: ${ValidityYears}y"
            "Passphrase: $gpgPassPlain"
            "%commit"
            ""
        ) -join "`n"

        $genRes = Invoke-ProcessWithStdin `
            -Executable $gpgExe `
            -ArgList @("--homedir", ".", "--batch", "--pinentry-mode", "loopback", "--gen-key") `
            -WorkingDirectory $tempGpgHome `
            -StdinText $batchSpec
        $batchSpec = $null
        if ($genRes.ExitCode -ne 0) {
            throw "gpg --gen-key failed with exit code $($genRes.ExitCode): $($genRes.StdErr.Trim())"
        }

        # Extract fingerprint
        $fprRes = Invoke-ProcessWithStdin `
            -Executable $gpgExe `
            -ArgList @("--homedir", ".", "--batch", "--with-colons", "--fingerprint", $PublisherEmail) `
            -WorkingDirectory $tempGpgHome
        if ($fprRes.ExitCode -ne 0) {
            throw "gpg --fingerprint failed with exit code $($fprRes.ExitCode): $($fprRes.StdErr.Trim())"
        }
        foreach ($line in ($fprRes.StdOut -split "`r?`n")) {
            if ($line.StartsWith("fpr:")) {
                $parts = $line.Split(":")
                if ($parts.Length -ge 10 -and $parts[9].Length -ge 16) {
                    $gpgFingerprint = $parts[9]
                    break
                }
            }
        }
        if ([string]::IsNullOrWhiteSpace($gpgFingerprint)) {
            throw "Failed to extract GPG fingerprint for $PublisherEmail"
        }

        $pubAscSecret = Join-Path $SecretDir "ARMAX-PGP-KEY.asc"
        $pubAscPublic = Join-Path $PublicCertDir "ARMAX-PGP-KEY.asc"
        $privAscSecret = Join-Path $SecretDir "GPG_PRIVATE_KEY.txt"
        $revAscSecret = Join-Path $SecretDir "gpg-revocation.asc"

        $pubRes = Invoke-ProcessWithStdin `
            -Executable $gpgExe `
            -ArgList @("--homedir", ".", "--batch", "--armor", "--export", $gpgFingerprint) `
            -WorkingDirectory $tempGpgHome
        if ($pubRes.ExitCode -ne 0 -or -not ($pubRes.StdOut -match "BEGIN PGP PUBLIC KEY BLOCK")) {
            throw "gpg --export failed with exit code $($pubRes.ExitCode): $($pubRes.StdErr.Trim())"
        }
        [System.IO.File]::WriteAllText($pubAscSecret, $pubRes.StdOut)
        Copy-Item -LiteralPath $pubAscSecret -Destination $pubAscPublic -Force

        # Supply the passphrase exclusively over stdin (--passphrase-fd 0), never in process argv.
        $privRes = Invoke-ProcessWithStdin `
            -Executable $gpgExe `
            -ArgList @("--homedir", ".", "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase-fd", "0", "--armor", "--export-secret-keys", $gpgFingerprint) `
            -WorkingDirectory $tempGpgHome `
            -StdinText ($gpgPassPlain + "`n")
        $privArmor = $privRes.StdOut
        if ($privRes.ExitCode -ne 0 -or -not ($privArmor -match "BEGIN PGP PRIVATE KEY BLOCK")) {
            throw "gpg --export-secret-keys failed with exit code $($privRes.ExitCode): $($privRes.StdErr.Trim())"
        }
        [System.IO.File]::WriteAllText($privAscSecret, $privArmor)

        # Copy revocation certificate generated in openpgp-revocs.d to signing_keys/gpg-revocation.asc
        $revocDir = Join-Path $tempGpgHome "openpgp-revocs.d"
        $revFile = Get-ChildItem -LiteralPath $revocDir -Filter "*.rev" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -eq $revFile) {
            throw "GPG revocation certificate was not generated under $revocDir"
        }
        $revContent = [System.IO.File]::ReadAllText($revFile.FullName)
        # Un-escape leading colon before -----BEGIN PGP PUBLIC KEY BLOCK----- so the revocation cert is ready for emergency use
        $revContent = $revContent -replace "(?m)^:-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----BEGIN PGP PUBLIC KEY BLOCK-----"
        [System.IO.File]::WriteAllText($revAscSecret, $revContent)

        Write-Host "    [OK] GPG Fingerprint      : $gpgFingerprint"
        Write-Host "    [OK] Public PGP Key       : $pubAscPublic"
        Write-Host "    [OK] Encrypted Secret Key : $privAscSecret"
        Write-Host "    [OK] Revocation Cert      : $revAscSecret"
    } else {
        Write-Warning "gpg executable not found; skipping GPG keypair generation."
    }

    if (-not $NonInteractiveTest) {
        Write-Host "`n==================================================================" -ForegroundColor Yellow
        Write-Host " IMPORTANT: STORE THESE PASSPHRASES IN YOUR PASSWORD MANAGER NOW!" -ForegroundColor Yellow
        Write-Host " Passphrases are shown ONCE in this terminal and NEVER saved to disk." -ForegroundColor Yellow
        Write-Host "==================================================================" -ForegroundColor Yellow
        Write-Host "  WINDOWS_PFX_PASSWORD : $pfxPasswordPlain" -ForegroundColor White
        if ($gpgPassPlain -ne "") {
            Write-Host "  GPG_PASSPHRASE       : $gpgPassPlain" -ForegroundColor White
        }
        Write-Host "==================================================================" -ForegroundColor Yellow
    }
} finally {
    if (-not [string]::IsNullOrWhiteSpace($certThumbprint)) {
        Remove-Item -LiteralPath "Cert:\CurrentUser\My\$certThumbprint" -Force -ErrorAction SilentlyContinue
    }
    if (-not [string]::IsNullOrWhiteSpace($tempGpgHome) -and (Test-Path -LiteralPath $tempGpgHome)) {
        if (-not [string]::IsNullOrWhiteSpace($gpgExe)) {
            $gpgConf = Join-Path (Split-Path $gpgExe -Parent) "gpgconf.exe"
            if (Test-Path -LiteralPath $gpgConf) {
                try {
                    $null = Invoke-ProcessWithStdin `
                        -Executable $gpgConf `
                        -ArgList @("--homedir", ".", "--kill", "gpg-agent") `
                        -WorkingDirectory $tempGpgHome
                } catch {
                    # Best-effort agent shutdown before deleting temporary GNUPGHOME.
                }
            }
        }
        Remove-Item -LiteralPath $tempGpgHome -Recurse -Force -ErrorAction SilentlyContinue
    }

    # Clear sensitive buffers and references before exit.
    [Array]::Clear($rngBytes, 0, $rngBytes.Length)
    [Array]::Clear($rngGpgBytes, 0, $rngGpgBytes.Length)
    if ($null -ne $pfxPasswordSecure) {
        $pfxPasswordSecure.Dispose()
    }
    $rng.Dispose()
    $pfxPasswordPlain = $null
    $gpgPassPlain = $null
    $batchSpec = $null
    $privArmor = $null
    $pfxBase64 = $null
}
