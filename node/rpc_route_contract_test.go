//go:build testhooks

package node

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

// rpcRouteContractGolden records, per request, the status code, the headers clients branch on,
// and the response shape of every RPC route. Regenerate only for an intended API change:
// ARMX_UPDATE_RPC_CONTRACT=1 go test -tags testhooks -run TestRPCRouteContract ./node
const rpcRouteContractGolden = "testdata/rpc_route_contract.golden"

var rpcContractPaths = []string{
	"/", "/nope", "/status", "/chain", "/balance", "/history", "/stats",
	"/supply/circulating", "/supply/total", "/supply/max", "/api/supply",
	"/tx", "/block", "/peers", "/mempool", "/getblocktemplate", "/getmininginfo",
	"/getnetworkhashps", "/block/submit", "/submitblock", "/tx/new", "/mine", "/mine/stop",
}

type rpcContractCase struct {
	method, path string
	auth         string // "", "basic", "key", "bad"
	origin       string
	host         string
	body         []byte
	bodyLabel    string
}

// paddedJSON returns a JSON body of exactly n bytes: leading whitespace followed by doc, so the
// decoder only reaches the document if the route's body limit allows n bytes.
func paddedJSON(n int, doc string) []byte {
	return append(bytes.Repeat([]byte(" "), n-len(doc)), doc...)
}

func rpcContractCases() []rpcContractCase {
	var cases []rpcContractCase
	for _, p := range rpcContractPaths {
		cases = append(cases,
			rpcContractCase{method: "GET", path: p},
			rpcContractCase{method: "PUT", path: p},
			rpcContractCase{method: "OPTIONS", path: p},
			rpcContractCase{method: "POST", path: p, auth: "bad"},
			rpcContractCase{method: "POST", path: p, auth: "key", origin: "http://evil.example"},
			rpcContractCase{method: "POST", path: p, auth: "key", host: "evil.example"},
		)
		// /mine with valid credentials and no body would start mining; it is covered below with
		// a body that stops before the job starts.
		if p != "/mine" {
			cases = append(cases,
				rpcContractCase{method: "POST", path: p},
				rpcContractCase{method: "POST", path: p, auth: "basic"},
				rpcContractCase{method: "POST", path: p, auth: "key"},
			)
		}
	}
	txLimit := 2*core.MaxTxSize + 16*1024
	blockLimit := core.MaxBlockSize + 64*1024
	cases = append(cases,
		rpcContractCase{method: "POST", path: "/mine", auth: "key", body: []byte(`{}`), bodyLabel: "empty-json"},
		rpcContractCase{method: "POST", path: "/mine", auth: "basic", body: []byte(`{}`), bodyLabel: "empty-json"},
		rpcContractCase{method: "POST", path: "/mine", body: []byte(`{}`), bodyLabel: "empty-json"},
		rpcContractCase{method: "POST", path: "/tx/new", body: paddedJSON(txLimit, `{}`), bodyLabel: "at-limit"},
		rpcContractCase{method: "POST", path: "/tx/new", body: paddedJSON(txLimit+1, `{}`), bodyLabel: "over-limit"},
		rpcContractCase{method: "POST", path: "/submitblock", auth: "key", body: paddedJSON(blockLimit, `{}`), bodyLabel: "at-limit"},
		rpcContractCase{method: "POST", path: "/submitblock", auth: "key", body: paddedJSON(blockLimit+1, `{}`), bodyLabel: "over-limit"},
		rpcContractCase{method: "POST", path: "/block/submit", auth: "basic", body: paddedJSON(blockLimit+1, `{}`), bodyLabel: "over-limit"},
		rpcContractCase{method: "POST", path: "/peers", auth: "basic", body: paddedJSON(16*1024+1, `{"peer":"203.0.113.5:19333"}`), bodyLabel: "over-limit"},
		rpcContractCase{method: "POST", path: "/mine/stop", auth: "key", body: paddedJSON(64*1024, `{}`), bodyLabel: "large"},
	)
	return cases
}

// TestRPCRouteContract pins the externally visible behavior of every RPC route — allowed
// methods, authentication level, body limits, cross-origin and Host guards, status codes and
// response schemas — so the route table refactor can be checked against the old handler.
func TestRPCRouteContract(t *testing.T) {
	core.LockNetworkForTesting(t)
	t.Setenv("ARMX_DATA_DIR", t.TempDir())
	t.Setenv("ARMX_MINE_KEY", "")
	bc := core.MustNewBlockchain(1)
	defer bc.Close()
	limiter := newIPRateLimiter()
	defer limiter.Close()
	cfg := &ServerConfig{
		RPCBind: "127.0.0.1",
		MineKey: "contract-mine-key-0123456789abcdef",
		auth:    &RPCAuthManager{User: "rpcuser", Password: "rpcpass", lockout: newAuthLockoutTracker()},
	}
	handler := NewRPCHandler(bc, nil, limiter, cfg)
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("rpcuser:rpcpass"))
	bad := "Basic " + base64.StdEncoding.EncodeToString([]byte("rpcuser:wrong"))

	var out strings.Builder
	for i, tc := range rpcContractCases() {
		r := httptest.NewRequest(tc.method, tc.path, bytes.NewReader(tc.body))
		// One client address per request keeps lockout and /mine throttling out of the contract.
		r.RemoteAddr = fmt.Sprintf("198.51.%d.%d:40000", 100+i/200, 1+i%200)
		r.Host = "127.0.0.1:19334"
		if tc.host != "" {
			r.Host = tc.host
		}
		switch tc.auth {
		case "basic":
			r.Header.Set("Authorization", basic)
		case "key":
			r.Header.Set("X-Mine-Key", cfg.MineKey)
		case "bad":
			r.Header.Set("Authorization", bad)
		}
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)

		body := w.Body.String()
		shape := "body=" + strings.TrimSuffix(body, "\n")
		if w.Code == 200 {
			// Successful responses carry live values (time, height, version); pin their schema.
			shape = "schema=" + jsonSchema(body)
		}
		label := tc.bodyLabel
		if label == "" {
			label = "-"
		}
		fmt.Fprintf(&out, "%s %s auth=%s origin=%s host=%s body=%s -> %d ct=%q www=%q allow-origin=%q %s\n",
			tc.method, tc.path, orDash(tc.auth), orDash(tc.origin), orDash(tc.host), label,
			w.Code, w.Header().Get("Content-Type"), w.Header().Get("WWW-Authenticate"),
			w.Header().Get("Access-Control-Allow-Origin"), shape)
	}

	got := out.String()
	if os.Getenv("ARMX_UPDATE_RPC_CONTRACT") == "1" {
		if err := os.MkdirAll(filepath.Dir(rpcRouteContractGolden), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(rpcRouteContractGolden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(rpcRouteContractGolden)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	wantLines := strings.Split(strings.ReplaceAll(string(want), "\r\n", "\n"), "\n")
	gotLines := strings.Split(got, "\n")
	if len(wantLines) != len(gotLines) {
		t.Errorf("contract has %d lines, golden %d", len(gotLines), len(wantLines))
	}
	for i := 0; i < len(wantLines) && i < len(gotLines); i++ {
		if wantLines[i] != gotLines[i] {
			t.Errorf("route contract changed:\n got: %s\nwant: %s", gotLines[i], wantLines[i])
		}
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// jsonSchema describes a JSON response by its top-level type and, for objects, sorted keys.
func jsonSchema(body string) string {
	var v interface{}
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return "non-json"
	}
	switch t := v.(type) {
	case map[string]interface{}:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return "object{" + strings.Join(keys, ",") + "}"
	case []interface{}:
		if len(t) > 0 {
			if obj, ok := t[0].(map[string]interface{}); ok {
				keys := make([]string, 0, len(obj))
				for k := range obj {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				return "array[object{" + strings.Join(keys, ",") + "}]"
			}
		}
		return "array"
	default:
		return fmt.Sprintf("%T", v)
	}
}
