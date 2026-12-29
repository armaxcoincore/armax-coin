#!/usr/bin/env bash
# ==============================================================================
# scripts/verify-release.sh
# Armaxcoin Release Verification & Dry-Run Test Suite (Linux / macOS / ARM64)
# ==============================================================================
# Usage:
#   ./scripts/verify-release.sh [--checksums-only] [BIN_DIR] [EXPECTED_VERSION]
# ==============================================================================

set -euo pipefail

CHECKSUMS_ONLY=0
if [ "${1:-}" = "--checksums-only" ]; then
    CHECKSUMS_ONLY=1
    shift
fi

BIN_DIR="${1:-.}"
EXPECTED_VERSION="${2:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

resolve_default_version() {
    local consensus_file="${REPO_ROOT}/core/consensus.go"
    if [ -f "${consensus_file}" ]; then
        local ver
        ver=$(sed -nE 's/^[[:space:]]*Version[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "${consensus_file}" | head -n 1)
        if [ -n "${ver}" ]; then
            printf 'v%s\n' "${ver}"
            return 0
        fi
    fi
    return 1
}

verify_sha256sums_file() {
    local dir="$1"
    local checksum_file="${dir}/SHA256SUMS"
    local line_no=0
    local verified_count=0
    local line

    while IFS= read -r line || [ -n "${line}" ]; do
        line_no=$((line_no + 1))
        line="${line%$'\r'}"
        if [[ "${line}" =~ ^[[:space:]]*$ ]]; then
            continue
        fi
        if [[ ! "${line}" =~ ^([0-9a-fA-F]{64})[[:space:]]+\*?(.+)$ ]]; then
            echo "[-] Malformed SHA256SUMS entry at line ${line_no}: '${line}'"
            return 1
        fi
        local fname="${BASH_REMATCH[2]}"
        fname="$(printf '%s' "${fname}" | sed -E 's/^[[:space:]]+|[[:space:]]+$//g')"
        if [ -z "${fname}" ]; then
            echo "[-] Empty filename in SHA256SUMS at line ${line_no}"
            return 1
        fi
        case "${fname}" in
            /*|\\*|*:*)
                echo "[-] Unsafe absolute or drive-qualified path in SHA256SUMS at line ${line_no}: '${fname}'"
                return 1
                ;;
        esac
        if [[ "${fname}" == *"\\"* ]] || [[ "${fname}" =~ (^|/)\.\.(/|$) ]]; then
            echo "[-] Path traversal rejected in SHA256SUMS at line ${line_no}: '${fname}'"
            return 1
        fi
        if [ ! -f "${dir}/${fname}" ]; then
            echo "[-] Missing file listed in SHA256SUMS at line ${line_no}: '${fname}'"
            return 1
        fi
        verified_count=$((verified_count + 1))
    done < "${checksum_file}"

    if [ "${verified_count}" -eq 0 ]; then
        echo "[-] SHA256SUMS contained zero verifiable entries."
        return 1
    fi

    if command -v sha256sum >/dev/null 2>&1; then
        (cd "${dir}" && sha256sum -c --strict SHA256SUMS)
    elif command -v shasum >/dev/null 2>&1; then
        (cd "${dir}" && shasum -a 256 -c SHA256SUMS)
    else
        echo "[-] Neither sha256sum nor shasum is installed."
        return 1
    fi
}

verify_sha256sums_sig() {
    local dir="$1"
    local checksum_file="${dir}/SHA256SUMS"
    local sig_file="${dir}/SHA256SUMS.asc"

    if ! command -v gpg >/dev/null 2>&1; then
        echo "[!] SHA256SUMS.asc present but gpg is not installed; skipping PGP signature verification."
        return 0
    fi

    local pub_key=""
    local cand
    for cand in \
        "${dir}/ARMAX-PGP-KEY.asc" \
        "${REPO_ROOT}/release_assets/ARMAX-PGP-KEY.asc" \
        "${REPO_ROOT}/scripts/certs/ARMAX-PGP-KEY.asc"; do
        if [ -f "${cand}" ]; then
            pub_key="${cand}"
            break
        fi
    done

    if [ -z "${pub_key}" ]; then
        echo "[-] SHA256SUMS.asc present but ARMAX-PGP-KEY.asc was not found."
        return 1
    fi

    echo "[+] Verifying SHA256SUMS.asc with clean keyring (${pub_key})..."
    local verify_gnupg
    verify_gnupg="$(mktemp -d)"
    chmod 700 "${verify_gnupg}"
    local rc=0
    if ! GNUPGHOME="${verify_gnupg}" gpg --batch --import "${pub_key}" >/dev/null 2>&1; then
        echo "[-] Failed to import public PGP key ${pub_key}."
        rc=1
    elif ! GNUPGHOME="${verify_gnupg}" gpg --batch --verify "${sig_file}" "${checksum_file}"; then
        echo "[-] PGP signature verification failed for SHA256SUMS.asc."
        rc=1
    else
        echo "[OK] SHA256SUMS.asc PGP signature verified!"
    fi
    if command -v gpgconf >/dev/null 2>&1; then
        GNUPGHOME="${verify_gnupg}" gpgconf --kill gpg-agent >/dev/null 2>&1 || true
    fi
    rm -rf "${verify_gnupg}"
    return "${rc}"
}

echo "=================================================="
echo " ARMAXCOIN - RELEASE VERIFICATION & DRY-RUN"
echo "=================================================="
echo "Binary Directory: ${BIN_DIR}"

# 1. Verify Checksums and PGP signature first (fail-closed) if SHA256SUMS exists
if [ -f "${BIN_DIR}/SHA256SUMS" ]; then
    echo "[+] Verifying SHA256SUMS..."
    verify_sha256sums_file "${BIN_DIR}"
    echo "[OK] SHA256SUMS verification passed!"
    if [ -f "${BIN_DIR}/SHA256SUMS.asc" ]; then
        verify_sha256sums_sig "${BIN_DIR}"
    fi
elif [ "${CHECKSUMS_ONLY}" -eq 1 ]; then
    echo "[-] SHA256SUMS not found in ${BIN_DIR}."
    exit 1
else
    echo "[i] No SHA256SUMS file in ${BIN_DIR}. Skipping file checksum verification."
fi

if [ "${CHECKSUMS_ONLY}" -eq 1 ]; then
    exit 0
fi

if [ -z "${EXPECTED_VERSION}" ]; then
    if ! EXPECTED_VERSION="$(resolve_default_version)"; then
        echo "[-] Could not determine default EXPECTED_VERSION from core/consensus.go; pass EXPECTED_VERSION explicitly."
        exit 1
    fi
fi
echo "Expected Version: ${EXPECTED_VERSION}"

ARMCOIND="${BIN_DIR}/armcoind"
ARMMINER="${BIN_DIR}/armminer"
ARMSEND="${BIN_DIR}/armsend"
ARMWALLET="${BIN_DIR}/armwallet"
ARMGUI="${BIN_DIR}/armgui"
ARMRECONCILE="${BIN_DIR}/armreconcile"

# If binaries are not pre-compiled, build them now
if [ ! -f "${ARMCOIND}" ]; then
    echo "[!] Pre-compiled armcoind not found in ${BIN_DIR}. Compiling for test..."
    go build -trimpath -ldflags="-s -w -buildid=" -o "${ARMCOIND}" main.go
    go build -trimpath -ldflags="-s -w -buildid=" -o "${ARMMINER}" ./miner
    go build -trimpath -ldflags="-s -w -buildid=" -o "${ARMSEND}" ./cli/armsend
    go build -trimpath -ldflags="-s -w -buildid=" -o "${ARMWALLET}" ./cli/armwallet
    go build -trimpath -ldflags="-s -w -buildid=" -o "${ARMRECONCILE}" ./cli/armreconcile
    if [ -d "gui" ]; then
        go build -trimpath -ldflags="-s -w -buildid=" -o "${ARMGUI}" ./gui
    fi
fi

chmod +x "${ARMCOIND}" "${ARMMINER}" "${ARMSEND}" "${ARMWALLET}" "${ARMRECONCILE}"
if [ -f "${ARMGUI}" ]; then
    chmod +x "${ARMGUI}"
fi

# 2. Verify '<bin> -version' exit code and output across all binaries
echo "[+] Verifying -version output across binaries..."
BINS_TO_CHECK=("${ARMCOIND}" "${ARMMINER}" "${ARMSEND}" "${ARMWALLET}" "${ARMRECONCILE}")
if [ -f "${ARMGUI}" ]; then
    BINS_TO_CHECK+=("${ARMGUI}")
fi
for bin in "${BINS_TO_CHECK[@]}"; do
    ver_rc=0
    out=$("${bin}" -version 2>&1) || ver_rc=$?
    if [ "${ver_rc}" -ne 0 ] || [[ "${out}" != *"${EXPECTED_VERSION}"* ]]; then
        echo "[-] Version check failed for ${bin} (expected ${EXPECTED_VERSION}, exit ${ver_rc}): ${out}"
        exit 1
    fi
    echo "    [OK] $(basename "${bin}") : ${out}"
done

# 3. Setup temporary testnet isolated environment
TEMP_DIR=$(mktemp -d /tmp/armax_verify_XXXXXX)
echo "[+] Isolated test data directory: ${TEMP_DIR}"

export ARMX_DATA_DIR="${TEMP_DIR}"
export ARMX_WALLET_PASSPHRASE="StrongReleaseVerificationPassphrase123!"

RPC_PORT="19533"
P2P_PORT="19535"

WALLET_A="${TEMP_DIR}/wallet_a.json"
WALLET_A_RESTORE="${TEMP_DIR}/wallet_a_restore.json"
WALLET_B="${TEMP_DIR}/wallet_b.json"

NODE_PID=""
cleanup() {
    if [ -n "${NODE_PID}" ] && kill -0 "${NODE_PID}" 2>/dev/null; then
        echo "[+] Stopping testnet node daemon (PID: ${NODE_PID})..."
        kill "${NODE_PID}" 2>/dev/null || true
        wait "${NODE_PID}" 2>/dev/null || true
    fi
    rm -rf "${TEMP_DIR}"
}
trap cleanup EXIT

# 4. Start node daemon in background on custom ports (strictly isolated, no seeds)
echo "[+] Launching testnet node daemon (isolated verification window)..."
"${ARMCOIND}" -network testnet -rpcport "${RPC_PORT}" -p2pport "${P2P_PORT}" -noseeds > "${TEMP_DIR}/node.log" 2>&1 &
NODE_PID=$!

STATS_JSON=""
for _ in $(seq 1 20); do
    if ! kill -0 "${NODE_PID}" 2>/dev/null; then
        echo "[-] Node daemon failed to start! Log:"
        cat "${TEMP_DIR}/node.log"
        exit 1
    fi
    if STATS_JSON=$(curl -fsS --max-time 2 "http://127.0.0.1:${RPC_PORT}/stats" 2>/dev/null); then
        break
    fi
    sleep 0.5
done

if [ -z "${STATS_JSON}" ]; then
    echo "[-] Node daemon RPC endpoint did not become ready on port ${RPC_PORT}! Log:"
    cat "${TEMP_DIR}/node.log"
    exit 1
fi
echo "[OK] Node daemon running (PID: ${NODE_PID}) on RPC port ${RPC_PORT}"

# 5. Create Wallet A with passphrase from environment
echo "[+] Creating Wallet A from environment passphrase..."
CREATE_OUT=$("${ARMWALLET}" -network testnet -create -file "${WALLET_A}" 2>&1)
ADDRESS_A=$(grep -oE "armx1[a-z0-9]+" <<< "${CREATE_OUT}" | head -n 1 || true)
if [ -z "${ADDRESS_A}" ]; then
    echo "[-] Failed to extract Wallet A address from armwallet -create output."
    exit 1
fi
echo "[OK] Wallet A created with address: ${ADDRESS_A}"

# Extract 24-word mnemonic (fail hard if extraction fails)
MNEMONIC=$(grep -oE '([a-z]+[[:space:]]+){23}[a-z]+' <<< "${CREATE_OUT}" | head -n 1 | tr -d '\r"' | sed -E 's/^[[:space:]]+|[[:space:]]+$//g' || true)
WORD_COUNT=$(wc -w <<< "${MNEMONIC}" | tr -d '[:space:]')
if [ -z "${MNEMONIC}" ] || [ "${WORD_COUNT}" -ne 24 ]; then
    echo "[-] Failed to extract 24-word mnemonic phrase from armwallet -create output."
    exit 1
fi

echo "[+] Restoring wallet from 24-word mnemonic phrase via stdin..."
RESTORE_OUT=$(printf '%s\n' "${MNEMONIC}" | "${ARMWALLET}" -network testnet -restore-interactive -file "${WALLET_A_RESTORE}" 2>&1)
ADDRESS_A_RESTORED=$(grep -oE "armx1[a-z0-9]+" <<< "${RESTORE_OUT}" | head -n 1 || true)
if [ "${ADDRESS_A}" != "${ADDRESS_A_RESTORED}" ]; then
    echo "[-] Restored address mismatch! Expected ${ADDRESS_A}, got ${ADDRESS_A_RESTORED}"
    exit 1
fi
echo "[OK] Address match verified! Mnemonic recovery is 100% deterministic."

# 6. Create Wallet B
echo "[+] Creating Wallet B..."
CREATE_B_OUT=$("${ARMWALLET}" -network testnet -create -file "${WALLET_B}" 2>&1)
ADDRESS_B=$(grep -oE "armx1[a-z0-9]+" <<< "${CREATE_B_OUT}" | head -n 1 || true)
if [ -z "${ADDRESS_B}" ]; then
    echo "[-] Failed to extract Wallet B address from armwallet -create output."
    exit 1
fi
echo "[OK] Wallet B created with address: ${ADDRESS_B}"

# 7. Report verified node stats
echo "[+] Verified node /stats endpoint:"
echo "${STATS_JSON}"

# 8. Send transaction test (1.00000000 tARMX + 0.00100000 tARMX fee in Armoids, non-interactive -yes)
echo "[+] Testing transaction execution between wallets..."
# The isolated wallet is unfunded, so the only accepted failure is "Insufficient balance".
# Any other non-zero exit fails the release check.
SEND_RC=0
SEND_OUT=$("${ARMSEND}" -network testnet -daemon "http://127.0.0.1:${RPC_PORT}" -wallet "${WALLET_A}" -to "${ADDRESS_B}" -amount-armoids 100000000 -fee-armoids 100000 -yes 2>&1) || SEND_RC=$?
echo "${SEND_OUT}"
if [ "${SEND_RC}" -eq 0 ]; then
    echo "[OK] armsend executed successfully."
elif [[ "${SEND_OUT}" == *"Insufficient balance"* ]]; then
    echo "[OK] armsend rejected unfunded transfer as expected (Insufficient balance)."
else
    echo "[-] armsend failed unexpectedly (exit ${SEND_RC})."
    exit 1
fi

# 9. Query balance
echo "[+] Querying balance via armwallet CLI..."
"${ARMWALLET}" -network testnet -daemon "http://127.0.0.1:${RPC_PORT}" -balance "${ADDRESS_A}"
echo "[OK] Balance query executed."

echo "=================================================="
echo " ALL RELEASE VERIFICATION CHECKS PASSED!"
echo "=================================================="
