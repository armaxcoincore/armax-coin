#!/usr/bin/env bash
# ==============================================================================
# scripts/check-seed.sh
# Armaxcoin Seed Node Health & Connectivity Inspector [L4-6]
# ==============================================================================
# Usage:
#   ./scripts/check-seed.sh [HOST] [NETWORK]
# Example:
#   ./scripts/check-seed.sh 127.0.0.1 testnet
#   ./scripts/check-seed.sh testnet-seed1.armax-coin.cloud testnet
#
# The P2P TLS identity (key type, SPKI SHA-256 fingerprint used for TOFU pins,
# key exchange) is read with OpenSSL >= 3.5, which supports ML-DSA-65 and hybrid
# ML-KEM. With an older OpenSSL (or LibreSSL) it falls back to the Go probe in
# scripts/p2ptlsprobe, which needs Go and this repository checkout.
# Override the choice with ARMX_CHECK_SEED_TLS=openssl|go|auto (default auto).
# ==============================================================================

set -euo pipefail

HOST="${1:-127.0.0.1}"
NETWORK="$(printf '%s' "${2:-testnet}" | tr '[:upper:]' '[:lower:]')"
PROBE_TIMEOUT="${ARMX_CHECK_SEED_TIMEOUT:-5}"

if ! [[ "${PROBE_TIMEOUT}" =~ ^[1-9][0-9]*$ ]]; then
    echo "[-] ERROR: ARMX_CHECK_SEED_TIMEOUT must be a positive integer (got '${PROBE_TIMEOUT}')" >&2
    exit 2
fi

case "${NETWORK}" in
    mainnet)
        P2P_PORT=19334
        RPC_PORT=19332
        ;;
    testnet)
        P2P_PORT=19335
        RPC_PORT=19333
        ;;
    *)
        echo "[-] ERROR: Unsupported network '${NETWORK}'. Expected 'mainnet' or 'testnet'." >&2
        exit 2
        ;;
esac

NETWORK_UPPER="$(printf '%s' "${NETWORK}" | tr '[:lower:]' '[:upper:]')"

run_with_timeout() {
    local secs="$1"
    shift
    if command -v timeout >/dev/null 2>&1; then
        timeout "${secs}" "$@"
    elif command -v gtimeout >/dev/null 2>&1; then
        gtimeout "${secs}" "$@"
    else
        "$@"
    fi
}

probe_tcp_port() {
    local host="$1"
    local port="$2"
    if command -v nc &>/dev/null; then
        nc -z -w "${PROBE_TIMEOUT}" "${host}" "${port}" 2>/dev/null
    else
        run_with_timeout "${PROBE_TIMEOUT}" bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "${host}" "${port}" 2>/dev/null
    fi
}

is_loopback_host() {
    local h
    h="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
    h="${h#[}"
    h="${h%]}"
    case "${h}" in
        localhost|localhost.|*.localhost|::1|0:0:0:0:0:0:0:1)
            return 0
            ;;
    esac
    if [[ "${h}" =~ ^127\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        local o1="${BASH_REMATCH[1]}" o2="${BASH_REMATCH[2]}" o3="${BASH_REMATCH[3]}"
        if [ "${o1}" -le 255 ] && [ "${o2}" -le 255 ] && [ "${o3}" -le 255 ]; then
            return 0
        fi
    fi
    if [[ "${h}" =~ ^::ffff:127\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        local o1="${BASH_REMATCH[1]}" o2="${BASH_REMATCH[2]}" o3="${BASH_REMATCH[3]}"
        if [ "${o1}" -le 255 ] && [ "${o2}" -le 255 ] && [ "${o3}" -le 255 ]; then
            return 0
        fi
    fi
    return 1
}

echo "=================================================="
echo " ARMAXCOIN - SEED NODE HEALTH MONITOR"
echo "=================================================="
echo "Target Host    : ${HOST}"
echo "Network Profile: ${NETWORK_UPPER}"
echo "Expected P2P   : ${P2P_PORT} (Public Ingress)"
echo "Expected RPC   : ${RPC_PORT} (Strict Loopback Only)"
echo "Probe Timeout  : ${PROBE_TIMEOUT}s"
echo "=================================================="

ERRORS=0

# 1. Probe P2P Port (Must be OPEN)
echo -n "[+] Testing P2P port ${P2P_PORT} connectivity... "
P2P_OPEN=0

if probe_tcp_port "${HOST}" "${P2P_PORT}"; then
    P2P_OPEN=1
fi

if [ "${P2P_OPEN}" -eq 1 ]; then
    echo "OPEN (PASS)"
else
    echo "CLOSED or UNREACHABLE (FAIL)"
    echo "    [-] ERROR: Seed node P2P port ${P2P_PORT} is not accepting connections!"
    ERRORS=$((ERRORS + 1))
fi

# 2. Probe the P2P TLS identity (key type, TOFU fingerprint, key exchange)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "${SCRIPT_DIR}")"
TLS_CHECKER="${ARMX_CHECK_SEED_TLS:-auto}"
if [[ "${HOST}" == *:* ]]; then
    P2P_ADDR="[${HOST}]:${P2P_PORT}"
else
    P2P_ADDR="${HOST}:${P2P_PORT}"
fi

# OpenSSL learned ML-DSA and the hybrid ML-KEM groups in 3.5; LibreSSL has neither.
openssl_supports_mldsa() {
    command -v openssl &>/dev/null || return 1
    local name ver major minor
    read -r name ver _ <<< "$(openssl version 2>/dev/null)"
    [ "${name}" = "OpenSSL" ] || return 1
    major="${ver%%.*}"
    minor="${ver#*.}"
    minor="${minor%%.*}"
    [[ "${major}" =~ ^[0-9]+$ && "${minor}" =~ ^[0-9]+$ ]] || return 1
    [ "${major}" -gt 3 ] || { [ "${major}" -eq 3 ] && [ "${minor}" -ge 5 ]; }
}

go_probe_available() {
    command -v go &>/dev/null && [ -f "${REPO_ROOT}/go.mod" ] && [ -d "${REPO_ROOT}/scripts/p2ptlsprobe" ]
}

# Each probe prints key_type=, spki_sha256= and group= lines, or fails.
probe_tls_openssl() {
    local groups=() out cert text
    if [ "${NETWORK}" = "mainnet" ]; then
        groups=(-groups X25519MLKEM768:SecP256r1MLKEM768)
    fi
    out=$(run_with_timeout "${PROBE_TIMEOUT}" openssl s_client -connect "${P2P_ADDR}" -tls1_3 "${groups[@]}" < /dev/null 2>&1) || return 1
    cert=$(openssl x509 2>/dev/null <<< "${out}") || return 1
    text=$(openssl x509 -noout -text <<< "${cert}")
    local key_type
    key_type=$(sed -n 's/^ *Public Key Algorithm: *//p' <<< "${text}" | head -n 1)
    if [ "${key_type}" = "id-ecPublicKey" ]; then
        if grep -q 'prime256v1\|P-256' <<< "${text}"; then
            key_type="ECDSA P-256"
        else
            key_type="ECDSA"
        fi
    fi
    echo "key_type=${key_type}"
    echo "spki_sha256=$(openssl x509 -noout -pubkey <<< "${cert}" | openssl pkey -pubin -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)"
    echo "group=$(sed -n 's/^Negotiated TLS1.3 group: *//p' <<< "${out}" | head -n 1)"
}

probe_tls_go() {
    (cd "${REPO_ROOT}" && go run ./scripts/p2ptlsprobe -addr "${P2P_ADDR}" -network "${NETWORK}" -timeout "${PROBE_TIMEOUT}s")
}

case "${TLS_CHECKER}" in
    openssl) openssl_supports_mldsa || TLS_CHECKER="none-openssl" ;;
    go) go_probe_available || TLS_CHECKER="none-go" ;;
    auto)
        if openssl_supports_mldsa; then
            TLS_CHECKER="openssl"
        elif go_probe_available; then
            TLS_CHECKER="go"
        else
            TLS_CHECKER="none"
        fi
        ;;
    *)
        echo "[-] ERROR: ARMX_CHECK_SEED_TLS must be openssl, go or auto (got '${TLS_CHECKER}')"
        exit 1
        ;;
esac

if [ "${P2P_OPEN}" -eq 1 ]; then
    echo -n "[+] Testing P2P TLS 1.3 identity on ${P2P_ADDR}... "
    case "${TLS_CHECKER}" in
        openssl | go)
            if TLS_INFO=$(probe_tls_"${TLS_CHECKER}" 2>/dev/null) && grep -q '^spki_sha256=[0-9a-f]\{64\}$' <<< "${TLS_INFO}"; then
                TLS_KEY=$(sed -n 's/^key_type=//p' <<< "${TLS_INFO}")
                TLS_FP=$(sed -n 's/^spki_sha256=//p' <<< "${TLS_INFO}")
                TLS_GROUP=$(sed -n 's/^group=//p' <<< "${TLS_INFO}")
                echo "OK (PASS, via ${TLS_CHECKER})"
                echo "    [*] Identity Key  : ${TLS_KEY:-unknown}"
                echo "    [*] SPKI SHA-256  : ${TLS_FP}"
                echo "    [*] Key Exchange  : ${TLS_GROUP:-unknown}"
                if [ "${NETWORK}" = "mainnet" ] && [ "${TLS_KEY}" != "ML-DSA-65" ]; then
                    echo "    [!] Warning: Mainnet identity is not ML-DSA-65 (identities created before ML-DSA-65 are kept as they are)."
                fi
            else
                echo "FAILED (FAIL)"
                echo "    [-] ERROR: TLS 1.3 handshake or certificate read failed on ${P2P_ADDR} (via ${TLS_CHECKER})."
                ERRORS=$((ERRORS + 1))
            fi
            ;;
        none-openssl)
            echo "SKIPPED"
            echo "    [!] Warning: ARMX_CHECK_SEED_TLS=openssl needs OpenSSL >= 3.5 for ML-DSA-65 and hybrid ML-KEM."
            ;;
        none-go)
            echo "SKIPPED"
            echo "    [!] Warning: ARMX_CHECK_SEED_TLS=go needs Go and the repository checkout (scripts/p2ptlsprobe)."
            ;;
        *)
            echo "SKIPPED"
            echo "    [!] Warning: no TLS checker available; install OpenSSL >= 3.5 or Go to read the ML-DSA-65 identity."
            ;;
    esac
fi

# 3. Probe RPC Port Security & Local Metrics
if is_loopback_host "${HOST}"; then
    echo "[+] Probing local RPC daemon on 127.0.0.1:${RPC_PORT}..."
    STATUS_JSON=$(curl -s --max-time "${PROBE_TIMEOUT}" "http://127.0.0.1:${RPC_PORT}/status" 2>/dev/null || true)
    STATS_JSON=$(curl -s --max-time "${PROBE_TIMEOUT}" "http://127.0.0.1:${RPC_PORT}/stats" 2>/dev/null || true)

    if [ -n "${STATS_JSON}" ]; then
        HEIGHT=$(grep -o '"height":[0-9]*' <<< "${STATS_JSON}" | cut -d: -f2 || echo "N/A")
        PEERS_ACTIVE=$(grep -o '"peers_active":[0-9]*' <<< "${STATS_JSON}" | cut -d: -f2 || echo "0")
        PEERS_KNOWN=$(grep -o '"peers_known":[0-9]*' <<< "${STATS_JSON}" | cut -d: -f2 || echo "0")
        VERSION=$(grep -o '"version":"[^"]*' <<< "${STATS_JSON}" | cut -d'"' -f4 || echo "N/A")
        SUPPLY=$(grep -o '"circulating_supply":[^,]*' <<< "${STATS_JSON}" | cut -d: -f2 || echo "N/A")

        echo "    [*] Node Version  : ${VERSION}"
        echo "    [*] Current Height: ${HEIGHT}"
        echo "    [*] Active Peers  : ${PEERS_ACTIVE} (Known: ${PEERS_KNOWN})"
        echo "    [*] Circ. Supply  : ${SUPPLY} ARMX"
        echo "[OK] Local RPC interface responsive and healthy."
    else
        echo "    [-] Warning: Local RPC daemon did not respond on port ${RPC_PORT}."
    fi
else
    # External target host: RPC port MUST be closed/firewalled to the public internet!
    echo -n "[+] Security Check: Verifying RPC port ${RPC_PORT} is BLOCKED from public internet... "
    RPC_EXPOSED=0
    if probe_tcp_port "${HOST}" "${RPC_PORT}"; then
        RPC_EXPOSED=1
    fi

    if [ "${RPC_EXPOSED}" -eq 1 ]; then
        echo "EXPOSED! (CRITICAL SECURITY FAILURE)"
        echo "    [-] CRITICAL: RPC port ${RPC_PORT} is accessible publicly on ${HOST}!"
        echo "        RPC MUST be restricted strictly to 127.0.0.1 loopback."
        ERRORS=$((ERRORS + 1))
    else
        echo "BLOCKED / CLOSED (PASS)"
        echo "    [OK] Security invariant verified: RPC daemon is not exposed to public traffic."
    fi
fi

echo "=================================================="
if [ "${ERRORS}" -eq 0 ]; then
    echo " Seed node check PASSED! All invariants satisfied."
    exit 0
else
    echo "ERROR Seed node check FAILED with ${ERRORS} error(s)."
    exit 1
fi
