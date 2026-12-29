#!/usr/bin/env bash
# ==============================================================================
# scripts/fresh-machine-test.sh
# Fresh Machine Verification via Clean Ubuntu Docker Container
# ==============================================================================
set -euo pipefail

GO_VERSION="1.27.5"
GO_TARBALL="go${GO_VERSION}.linux-amd64.tar.gz"
GO_SHA256="174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"

echo "=================================================="
echo " ARMAXCOIN - FRESH MACHINE DOCKER VERIFICATION"
echo "=================================================="

if ! command -v docker &> /dev/null; then
    echo "[!] Docker is not installed on this system."
    echo "    To test on a clean machine, install Docker or use an Ubuntu VPS."
    exit 1
fi

echo "[+] Launching fresh Ubuntu 24.04 container with Go ${GO_VERSION}..."
docker run --rm \
    -v "$(pwd):/build:ro" \
    -w /build \
    -e "GO_VERSION=${GO_VERSION}" \
    -e "GO_TARBALL=${GO_TARBALL}" \
    -e "GO_SHA256=${GO_SHA256}" \
    ubuntu:24.04 bash -c '
    set -euo pipefail
    apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git build-essential
    echo "[+] Downloading and verifying official Go ${GO_VERSION} toolchain..."
    curl -fsSL "https://go.dev/dl/${GO_TARBALL}" -o /tmp/go.tar.gz
    echo "${GO_SHA256}  /tmp/go.tar.gz" | sha256sum -c -
    tar -C /usr/local -xzf /tmp/go.tar.gz
    rm -f /tmp/go.tar.gz
    export PATH=/usr/local/go/bin:$PATH
    go version

    echo "[+] Running reproducible compilation on clean container..."
    go build -trimpath -ldflags="-s -w -buildid=" -o /tmp/armcoind main.go
    go build -trimpath -ldflags="-s -w -buildid=" -o /tmp/armminer ./miner
    go build -trimpath -ldflags="-s -w -buildid=" -o /tmp/armsend ./cli/armsend
    go build -trimpath -ldflags="-s -w -buildid=" -o /tmp/armwallet ./cli/armwallet
    go build -trimpath -ldflags="-s -w -buildid=" -o /tmp/armreconcile ./cli/armreconcile
    go build -trimpath -ldflags="-s -w -buildid=" -o /tmp/armgui ./gui

    echo "[+] Running release verification inside clean container..."
    ./scripts/verify-release.sh /tmp
    echo " Fresh machine container test PASSED!"
'
