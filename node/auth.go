package node

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
	"github.com/armaxcoincore/armax-coin/internal/rpcauth"
)

// RPCAuthManager holds the RPC credentials of one server instance. GlobalAuth backs the
// package-level wrappers (InitRPCAuth, Authenticate); embedded servers use their own manager so
// that several instances in one process do not overwrite each other's cookie or lockouts.
type RPCAuthManager struct {
	User     string
	Password string
	Cookie   string
	lock     sync.RWMutex
	// lockout is this manager's per-client failure tracker; nil means globalAuthLockout.
	lockout *authLockoutTracker
}

// newInstanceRPCAuth returns a manager with its own lockout tracker and a cookie freshly persisted
// under dataDir (empty: the directory GetRPCAuthCookiePath uses). The manager is returned even on
// error, with cookie auth inactive, so callers can keep serving with armax.conf credentials as
// InitRPCAuth allows.
func newInstanceRPCAuth(confUser, confPass, dataDir string) (*RPCAuthManager, error) {
	m := &RPCAuthManager{lockout: newAuthLockoutTracker()}
	return m, m.initCredentials(confUser, confPass, rpcauth.CookiePathIn(dataDir, core.GetActiveNetwork().Name))
}

func (m *RPCAuthManager) lockoutTracker() *authLockoutTracker {
	if m.lockout != nil {
		return m.lockout
	}
	return globalAuthLockout
}

var (
	GlobalAuth             = &RPCAuthManager{}
	AllowInsecureLocalhost atomic.Bool // [N-19] Opt-in flag for unauthenticated localhost requests
)

type authFailureRecord struct {
	count    int
	lastFail time.Time
}

// authLockoutTracker counts failed logins and locks clients out. Its methods take the host part of
// the remote address and store it under clientSourceKey.
type authLockoutTracker struct {
	sync.Mutex
	fails    map[string]authFailureRecord
	lockouts map[string]time.Time
}

var globalAuthLockout = newAuthLockoutTracker()

func newAuthLockoutTracker() *authLockoutTracker {
	return &authLockoutTracker{
		fails:    make(map[string]authFailureRecord),
		lockouts: make(map[string]time.Time),
	}
}

func (alt *authLockoutTracker) isLocked(ip string) bool {
	ip = clientSourceKey(ip)
	alt.Lock()
	defer alt.Unlock()
	if exp, ok := alt.lockouts[ip]; ok {
		if time.Now().Before(exp) {
			return true
		}
		delete(alt.lockouts, ip)
		delete(alt.fails, ip)
	}
	return false
}

func (alt *authLockoutTracker) recordFailure(ip string) {
	ip = clientSourceKey(ip)
	alt.Lock()
	defer alt.Unlock()
	now := time.Now()

	// Prune stale failure entries (> 15 minutes) periodically if tracking more than 1,000 IPs [v1.0.6]
	if len(alt.fails)%500 == 0 && len(alt.fails) > 1000 {
		cutoff := now.Add(-15 * time.Minute)
		for k, rec := range alt.fails {
			if rec.lastFail.Before(cutoff) {
				delete(alt.fails, k)
				delete(alt.lockouts, k)
			}
		}
	}
	// Bound total memory: enforce hard cap at 5,000 entries [v1.0.6, FIX-06]
	// Eviction Strategy:
	// 1. Pass 1: Evict expired lockouts and stale failures older than 5 minutes.
	// 2. Pass 2: If still at or above cap (5,000), evict non-locked failure records
	//    (IPs with 1-4 failures) first, strictly protecting active, unexpired lockouts
	//    from being evicted by high-volume IP flood attacks.
	// 3. Pass 3: Emergency fallback: If all entries in tracker are locked, evict excess
	//    down to 4,000 entries to prevent node memory exhaustion / OOM, starting with the
	//    lockouts that end first, so brief lockouts cannot displace a persistent guesser's.
	if len(alt.fails) >= 5000 {
		cutoff := now.Add(-5 * time.Minute)
		for k, rec := range alt.fails {
			exp, isLocked := alt.lockouts[k]
			if isLocked {
				if now.After(exp) {
					delete(alt.lockouts, k)
					delete(alt.fails, k)
				}
			} else if rec.lastFail.Before(cutoff) {
				delete(alt.fails, k)
			}
		}

		// Pass 2: Prioritize evicting non-locked failures to protect active lockouts
		if len(alt.fails) >= 5000 {
			for k := range alt.fails {
				if k == ip {
					continue
				}
				if _, isLocked := alt.lockouts[k]; !isLocked {
					delete(alt.fails, k)
					if len(alt.fails) < 4000 {
						break
					}
				}
			}
		}

		// Pass 3: Emergency fallback under flood of uniquely locked IPs
		if len(alt.fails) >= 5000 {
			locked := make([]string, 0, len(alt.fails))
			for k := range alt.fails {
				if k != ip {
					locked = append(locked, k)
				}
			}
			slices.SortFunc(locked, func(a, b string) int {
				return alt.lockouts[a].Compare(alt.lockouts[b])
			})
			for _, k := range locked[:len(alt.fails)-4000] {
				delete(alt.fails, k)
				delete(alt.lockouts, k)
			}
		}
	}

	rec := alt.fails[ip]
	rec.count++
	rec.lastFail = now
	alt.fails[ip] = rec

	if rec.count >= 10 {
		alt.lockouts[ip] = now.Add(10 * time.Minute)
	} else if rec.count >= 5 {
		alt.lockouts[ip] = now.Add(1 * time.Minute)
	}
}

func (alt *authLockoutTracker) recordSuccess(ip string) {
	ip = clientSourceKey(ip)
	alt.Lock()
	defer alt.Unlock()
	delete(alt.fails, ip)
	delete(alt.lockouts, ip)
}

// GetRPCAuthCookiePath returns the network-scoped cookie path shared by the
// daemon and local clients. It prevents clients from guessing based on their
// working directory when ARMX_DATA_DIR is configured.
func GetRPCAuthCookiePath() string {
	return rpcauth.CookiePath(core.GetActiveNetwork().Name)
}

var (
	constantTimeCompareKeyOnce sync.Once
	constantTimeCompareKey     [32]byte
)

func getConstantTimeCompareKey() []byte {
	constantTimeCompareKeyOnce.Do(func() {
		if _, err := rand.Read(constantTimeCompareKey[:]); err != nil {
			panic(fmt.Errorf("crypto/rand failed to initialize RPC auth HMAC key: %w", err))
		}
	})
	return constantTimeCompareKey[:]
}

// constantTimeCompare performs a secure, timing-attack-resistant string equality comparison
// without leaking string length via early termination or comparison length.
func constantTimeCompare(a, b string) bool {
	key := getConstantTimeCompareKey()
	macA := hmac.New(sha256.New, key)
	_, _ = macA.Write([]byte(a))
	sumA := macA.Sum(nil)

	macB := hmac.New(sha256.New, key)
	_, _ = macB.Write([]byte(b))
	sumB := macB.Sum(nil)

	return subtle.ConstantTimeCompare(sumA, sumB) == 1
}

// InitRPCAuth initializes authentication credentials and writes armax.cookie file.
// Propagates all errors from rand.Read, directory creation, file write, sync, and atomic rename.
// Cookie auth is NOT marked active unless the cookie file has been successfully persisted with 0600 permissions [Phase 7].
func InitRPCAuth(confUser, confPass string) error {
	// The cookie goes to the path local clients look in, not to a data_dir of the config file.
	return GlobalAuth.initCredentials(confUser, confPass, GetRPCAuthCookiePath())
}

// initCredentials sets m's credentials and persists a new cookie to cookieFile (see InitRPCAuth).
func (m *RPCAuthManager) initCredentials(confUser, confPass, cookieFile string) error {
	m.lock.Lock()
	defer m.lock.Unlock()

	m.User = confUser
	m.Password = confPass
	m.Cookie = "" // Invalidate existing cookie until new one is successfully persisted

	// Generate random 16-byte hex token for cookie authentication
	tokenBytes := make([]byte, 16)
	if _, err := rand.Read(tokenBytes); err != nil {
		return fmt.Errorf("failed to generate random bytes for RPC cookie: %w", err)
	}
	cookieToken := hex.EncodeToString(tokenBytes)

	targetDir := filepath.Dir(cookieFile)

	if err := os.MkdirAll(targetDir, 0700); err != nil {
		return fmt.Errorf("failed to create directory for RPC cookie at %s: %w", targetDir, err)
	}

	cookieContent := fmt.Sprintf("__cookie__:%s\n", cookieToken)

	// Atomic write with 0600 permissions: unique temp file + sync + rename [Follow-up Point 6]
	tmpFile, err := os.CreateTemp(targetDir, "cookie-*.tmp")
	if err != nil {
		return fmt.Errorf("failed to create temporary cookie file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	_ = os.Chmod(tmpPath, 0600)
	if _, err := tmpFile.Write([]byte(cookieContent)); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to write cookie data: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to sync cookie file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("failed to close cookie file: %w", err)
	}
	if err := os.Rename(tmpPath, cookieFile); err != nil {
		// F-02: Do NOT speculatively delete the existing cookie file on rename failure.
		return fmt.Errorf("failed to atomically rename cookie file: %w", err)
	}
	tmpPath = "" // rename succeeded
	_ = os.Chmod(cookieFile, 0600)

	// Cookie is securely written; activate cookie auth
	m.Cookie = cookieToken
	return nil
}

// isTrustedLocalRequest reports whether r arrived directly over loopback, not through a reverse
// proxy (X-Forwarded-For, X-Real-IP or Forwarded present).
func isTrustedLocalRequest(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	isProxied := r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-IP") != "" || r.Header.Get("Forwarded") != ""
	return isLoopbackClient(host) && !isProxied
}

// isLoopbackClient reports whether host, the host part of a remote address, is this machine.
func isLoopbackClient(host string) bool {
	return host == "127.0.0.1" || host == "::1" || strings.EqualFold(host, "localhost")
}

// minLockoutBypassMineKeyLen is the shortest configured X-Mine-Key that may authenticate a trusted
// loopback client while its IP is locked out; shorter, possibly guessable keys stay subject to it.
const minLockoutBypassMineKeyLen = 32

// Authenticate verifies HTTP Basic Auth credentials from incoming RPC requests using constant-time checks.
//
// The per-IP lockout is enforced before any credential check, except for trusted loopback clients:
// local wallets, miners and the GUI share 127.0.0.1, so stale-cookie or header-less probes would
// otherwise lock all of them out. While their IP is locked, such clients can still authenticate
// with the random cookie, but not with armax.conf credentials, and a success does not lift the
// lockout, so password guessing over loopback stays rate limited.
func Authenticate(r *http.Request) bool {
	return GlobalAuth.authenticate(r)
}

// authenticate checks r against m's credentials and lockout tracker (see Authenticate).
func (m *RPCAuthManager) authenticate(r *http.Request) bool {
	m.lock.RLock()
	defer m.lock.RUnlock()
	lockout := m.lockoutTracker()

	clientIP, _, _ := net.SplitHostPort(r.RemoteAddr)
	if clientIP == "" {
		clientIP = r.RemoteAddr
	}
	isTrustedLocal := isTrustedLocalRequest(r)
	locked := lockout.isLocked(clientIP)
	if locked && !isTrustedLocal {
		return false
	}

	// [N-19] Insecure localhost bypass mode is allowed ONLY if explicitly opted in via AllowInsecureLocalhost
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		if AllowInsecureLocalhost.Load() && isTrustedLocal {
			return true
		}
		lockout.recordFailure(clientIP)
		return false
	}

	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Basic") {
		lockout.recordFailure(clientIP)
		return false
	}

	payload, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		lockout.recordFailure(clientIP)
		return false
	}

	cred := strings.SplitN(string(payload), ":", 2)
	if len(cred) != 2 {
		lockout.recordFailure(clientIP)
		return false
	}
	user, pass := cred[0], cred[1]

	// 1. Check against explicit armax.conf credentials with constant-time comparison. Skipped while
	// the IP is locked: these may be low-entropy and must stay behind the lockout.
	if !locked && m.User != "" && m.Password != "" {
		if constantTimeCompare(user, m.User) && constantTimeCompare(pass, m.Password) {
			lockout.recordSuccess(clientIP)
			return true
		}
	}

	// 2. Check against .cookie token with constant-time comparison (only when non-empty). The cookie
	// proves access to this machine's data directory, so it counts only for clients on this machine:
	// a leaked cookie file is of no use to other hosts or behind a reverse proxy.
	if isTrustedLocal && m.Cookie != "" {
		if constantTimeCompare(user, "__cookie__") && constantTimeCompare(pass, m.Cookie) {
			if !locked {
				lockout.recordSuccess(clientIP)
			}
			return true
		}
	}

	lockout.recordFailure(clientIP)
	return false
}

// RequireAuth wraps an http.HandlerFunc with authentication enforcement
func RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !Authenticate(r) {
			w.Header().Set("WWW-Authenticate", `Basic realm="Armaxcoin RPC"`)
			http.Error(w, `{"error":"401 Unauthorized: Valid RPC credentials required"}`, http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

// ResetRPCAuthForTesting resets auth state and clears IP lockouts (used in unit tests)
func ResetRPCAuthForTesting() {
	GlobalAuth.lock.Lock()
	defer GlobalAuth.lock.Unlock()
	GlobalAuth.User = ""
	GlobalAuth.Password = ""
	GlobalAuth.Cookie = ""

	globalAuthLockout.Lock()
	globalAuthLockout.fails = make(map[string]authFailureRecord)
	globalAuthLockout.lockouts = make(map[string]time.Time)
	globalAuthLockout.Unlock()
}
