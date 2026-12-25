// Package rpcauth guards the credentials that the command-line tools send to a daemon's HTTP
// RPC. Basic Auth credentials and the X-Mine-Key header are bearer secrets: sent over cleartext
// http:// to a host that is not on the local machine they can be read and replayed by anyone on
// the path. Every client in this repository attaches them through this package so the rule is
// enforced in one place.
package rpcauth

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func cookiePathForNetwork(dataDir, netName string) string {
	subDir := netName
	if subDir == "" {
		subDir = "mainnet"
	}
	targetDir := subDir
	if dataDir != "" {
		targetDir = dataDir
		base := filepath.Base(dataDir)
		sameNetworkDir := base == subDir
		if runtime.GOOS == "windows" {
			sameNetworkDir = strings.EqualFold(base, subDir)
		}
		if !sameNetworkDir {
			targetDir = filepath.Join(dataDir, subDir)
		}
	}
	return filepath.Join(targetDir, "armax.cookie")
}

// CookiePathIn returns the armax.cookie path of a node whose data directory is dataDir, following
// the layout of CookiePath but without creating directories. An empty dataDir means ARMX_DATA_DIR.
func CookiePathIn(dataDir, netName string) string {
	if dataDir == "" {
		return CookiePathReadOnly(netName)
	}
	return cookiePathForNetwork(dataDir, netName)
}

// CookiePathReadOnly returns the network-scoped armax.cookie path without creating missing
// directories, so read-only clients do not leave empty directories on disk.
func CookiePathReadOnly(netName string) string {
	return cookiePathForNetwork(os.Getenv("ARMX_DATA_DIR"), netName)
}

// CookiePath returns the network-scoped armax.cookie path shared by the daemon and local clients:
// <ARMX_DATA_DIR>/<network>/armax.cookie (or <network>/armax.cookie relative to the working
// directory when ARMX_DATA_DIR is unset). A data directory already named after the network is used
// as is. An empty netName means "mainnet". The directory is created with 0700 so the daemon can
// write the cookie there.
func CookiePath(netName string) string {
	p := CookiePathReadOnly(netName)
	_ = os.MkdirAll(filepath.Dir(p), 0700)
	return p
}

// MineKeyHeader is the HTTP header that carries the mining secret.
const MineKeyHeader = "X-Mine-Key"

// ErrCleartextCredentials is returned when RPC credentials would be sent over http:// to a host
// that is not loopback.
var ErrCleartextCredentials = errors.New("refusing to send RPC credentials over cleartext http:// to a non-loopback host; use https:// or a loopback daemon")

// IsLoopbackHost reports whether host (without port or brackets) is the local machine:
// "localhost", an IPv4 127.0.0.0/8 address, or the IPv6 loopback ::1. Names other than
// "localhost" are never resolved, so a DNS answer cannot turn a remote host into a local one.
func IsLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// IsLoopbackURL reports whether the URL points at the local machine. Unparseable URLs are
// treated as not loopback.
func IsLoopbackURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return false
	}
	return IsLoopbackHost(u.Hostname())
}

// CheckTransport returns ErrCleartextCredentials when secrets must not be sent to endpoint:
// the scheme is not https and the host is not loopback. A loopback daemon may use http://
// because the traffic never leaves the machine.
func CheckTransport(endpoint string) error {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("invalid RPC endpoint %q: cannot verify the transport for credentials", sanitize(endpoint))
	}
	if strings.EqualFold(u.Scheme, "https") || IsLoopbackHost(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("%w (host %q)", ErrCleartextCredentials, u.Hostname())
}

// SetBasicAuth attaches Basic Auth credentials to req. With empty credentials it does nothing.
// With credentials it first checks the request URL via CheckTransport and returns the error
// without touching the request when the transport is not allowed.
func SetBasicAuth(req *http.Request, user, pass string) error {
	if user == "" && pass == "" {
		return nil
	}
	if err := CheckTransport(req.URL.String()); err != nil {
		return err
	}
	req.SetBasicAuth(user, pass)
	return nil
}

// SetMineKey attaches the mining secret header to req under the same transport rule as
// SetBasicAuth. With an empty key it does nothing.
func SetMineKey(req *http.Request, key string) error {
	if key == "" {
		return nil
	}
	if err := CheckTransport(req.URL.String()); err != nil {
		return err
	}
	req.Header.Set(MineKeyHeader, key)
	return nil
}

// SanitizeURL drops any userinfo from a URL before it is logged or echoed in an error, so
// embedded RPC passwords are never printed.
func SanitizeURL(raw string) string {
	return sanitize(raw)
}

// sanitize drops any userinfo from a URL before it is echoed in an error, so a password typed
// into a daemon URL is never printed.
func sanitize(raw string) string {
	if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.User != nil {
		u.User = nil
		return u.String()
	}
	return raw
}
