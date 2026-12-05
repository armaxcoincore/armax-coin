package node

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
)

// rpcAuthLevel is the credential a route requires before its handler runs.
type rpcAuthLevel int

const (
	// rpcAuthNone serves the route to any client (subject to the global rate limit and guards).
	rpcAuthNone rpcAuthLevel = iota
	// rpcAuthRPC requires valid RPC credentials (armax.conf user/password or the cookie).
	rpcAuthRPC
	// rpcAuthMiner accepts RPC credentials or the configured X-Mine-Key.
	rpcAuthMiner
)

// rpcErrorStyle selects the body format a route uses for the errors the middleware writes, so
// each route keeps the exact responses its clients already parse.
type rpcErrorStyle int

const (
	// rpcErrorPlain writes http.Error with a {"error": msg} JSON string (text/plain header).
	rpcErrorPlain rpcErrorStyle = iota
	// rpcErrorStatusMessage writes application/json {"status":"error","message": msg}.
	rpcErrorStatusMessage
)

// rpcRoute is one entry of the RPC route table: the path, the methods it accepts, the
// credential it requires, its request body limit, and the handler that runs once those checks
// pass. Checks run in a fixed order: method, cross-origin guard, authentication, body limit.
type rpcRoute struct {
	path string
	// methods lists the accepted HTTP methods; nil accepts any method.
	methods []string
	// errorStyle and the *Msg fields define the responses written when a check fails.
	errorStyle rpcErrorStyle
	methodMsg  string
	// originGuardMsg, when set, rejects a disallowed Origin or Referer with 403 and this message.
	originGuardMsg string
	auth           rpcAuthLevel
	// authMethods limits authentication to these methods; nil applies it to every method.
	authMethods []string
	unauthMsg   string
	// bodyLimit caps the request body in bytes (0 = no cap); limitMethods restricts the cap to
	// these methods, nil applies it to every method.
	bodyLimit    int64
	limitMethods []string
	handler      http.HandlerFunc
}

func methodIn(list []string, method string) bool {
	return list == nil || slices.Contains(list, method)
}

func (rt *rpcRoute) writeError(w http.ResponseWriter, code int, msg string) {
	switch rt.errorStyle {
	case rpcErrorStatusMessage:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":  "error",
			"message": msg,
		})
	case rpcErrorPlain:
		b, _ := json.Marshal(map[string]string{"error": msg})
		http.Error(w, string(b), code)
	default:
		panic(fmt.Sprintf("rpc route %q: unknown error style %d", rt.path, rt.errorStyle))
	}
}

// serve wraps the route handler with the route's method, origin, auth and body-limit checks.
func (rt *rpcRoute) serve(cfg *ServerConfig, rpcAuth *RPCAuthManager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if rt.methods != nil && !slices.Contains(rt.methods, r.Method) {
			rt.writeError(w, http.StatusMethodNotAllowed, rt.methodMsg)
			return
		}
		if rt.originGuardMsg != "" {
			if origin := r.Header.Get("Origin"); origin != "" && !isAllowedOrigin(origin) {
				rt.writeError(w, http.StatusForbidden, rt.originGuardMsg)
				return
			}
			if referer := r.Header.Get("Referer"); referer != "" && !isAllowedOrigin(referer) {
				rt.writeError(w, http.StatusForbidden, rt.originGuardMsg)
				return
			}
		}
		if rt.auth != rpcAuthNone && methodIn(rt.authMethods, r.Method) {
			var ok bool
			switch rt.auth {
			case rpcAuthRPC:
				ok = rpcAuth.authenticate(r)
			case rpcAuthMiner:
				ok = isAuthorizedMiner(r, cfg)
			}
			if !ok {
				w.Header().Set("WWW-Authenticate", `Basic realm="Armaxcoin RPC"`)
				rt.writeError(w, http.StatusUnauthorized, rt.unauthMsg)
				return
			}
		}
		if rt.bodyLimit > 0 && methodIn(rt.limitMethods, r.Method) {
			r.Body = http.MaxBytesReader(w, r.Body, rt.bodyLimit)
		}
		rt.handler(w, r)
	}
}

// registerRPCRoutes installs the route table on mux. A duplicate path is a programming error.
func registerRPCRoutes(mux *http.ServeMux, routes []rpcRoute, cfg *ServerConfig, rpcAuth *RPCAuthManager) {
	seen := make(map[string]bool, len(routes))
	for i := range routes {
		rt := &routes[i]
		if seen[rt.path] {
			panic(fmt.Sprintf("duplicate RPC route %q", rt.path))
		}
		seen[rt.path] = true
		mux.HandleFunc(rt.path, rt.serve(cfg, rpcAuth))
	}
}
