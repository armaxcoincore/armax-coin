package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

// newDaemonServer starts a server that answers like an armcoind of the active network: every
// response carries X-Network-ID.
func newDaemonServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	netID := core.NetworkID()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Network-ID", netID)
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFetchBlockTemplateSendsAuthAndDecodes(t *testing.T) {
	srv := newDaemonServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/getblocktemplate" {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		if r.Header.Get("X-Mine-Key") != "k" {
			t.Errorf("missing X-Mine-Key header")
		}
		if u, p, ok := r.BasicAuth(); !ok || u != "u" || p != "p" {
			t.Errorf("missing basic auth")
		}
		_ = json.NewEncoder(w).Encode(BlockTemplate{CoinbaseValue: 42})
	})

	tmpl, err := fetchBlockTemplate(t.Context(), srv.Client(), srv.URL, "k", "u", "p")
	if err != nil {
		t.Fatalf("fetchBlockTemplate: %v", err)
	}
	if tmpl.CoinbaseValue != 42 {
		t.Fatalf("CoinbaseValue = %d, want 42", tmpl.CoinbaseValue)
	}
}

func TestFetchBlockTemplateRejectsNonOK(t *testing.T) {
	srv := newDaemonServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusUnauthorized)
	})

	_, err := fetchBlockTemplate(t.Context(), srv.Client(), srv.URL, "", "", "")
	if err == nil || !strings.Contains(err.Error(), "401") || errors.Is(err, errNodeSyncing) {
		t.Fatalf("expected HTTP 401 error, got %v", err)
	}
}

func TestFetchBlockTemplateRejectsInvalidJSON(t *testing.T) {
	srv := newDaemonServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	})

	if _, err := fetchBlockTemplate(t.Context(), srv.Client(), srv.URL, "", "", ""); err == nil {
		t.Fatal("expected decode error")
	}
}

func TestSubmitSolvedBlockAcceptedAndRejected(t *testing.T) {
	srv := newDaemonServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/block/submit" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		var b core.Block
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Errorf("body is not a block: %v", err)
		}
		switch b.Index {
		case 7:
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(SubmitBlockResponse{Status: "rejected", Message: "stale tip"})
		case 8:
			_, _ = w.Write([]byte("<html>welcome</html>"))
		default:
			_ = json.NewEncoder(w).Encode(SubmitBlockResponse{Status: "accepted", Height: b.Index})
		}
	})

	res, err := submitSolvedBlock(srv.Client(), srv.URL, core.Block{Index: 3}, "", "", "")
	if err != nil || res.Status != "accepted" || res.Height != 3 {
		t.Fatalf("accepted case: res=%+v err=%v", res, err)
	}

	res, err = submitSolvedBlock(srv.Client(), srv.URL, core.Block{Index: 7}, "", "", "")
	if err == nil || !strings.Contains(err.Error(), "stale tip") || res == nil {
		t.Fatalf("rejected case: res=%+v err=%v", res, err)
	}

	if _, err := submitSolvedBlock(srv.Client(), srv.URL, core.Block{Index: 8}, "", "", ""); err == nil {
		t.Fatal("a 200 response that is not a submit result was taken for an answer")
	}
}

// TestCallDaemon_RefusesOtherServers covers the rules that every daemon request of the miner
// shares.
func TestCallDaemon_RefusesOtherServers(t *testing.T) {
	netID := core.NetworkID()
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		wantErr string // "" means the response is used
	}{
		{"active network", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Network-ID", netID)
			_, _ = w.Write([]byte("0123456789"))
		}, ""},
		{"other network", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Network-ID", "ARMX-SOAK-1")
			_, _ = w.Write([]byte("0123456789"))
		}, `"ARMX-SOAK-1"`},
		{"not an armcoind", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "bad gateway", http.StatusBadGateway)
		}, "HTTP 502"},
		{"body above the limit", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Network-ID", netID)
			_, _ = w.Write([]byte("0123456789a"))
		}, "larger than 10 bytes"},
		{"truncated body", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Network-ID", netID)
			w.Header().Set("Content-Length", "9")
			_, _ = w.Write([]byte("0123"))
		}, "read daemon response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			status, body, err := callDaemon(t.Context(), srv.Client(), http.MethodGet, srv.URL, nil, daemonAuth{}, 10)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || body != nil {
					t.Fatalf("status %d, body %q, err = %v; want an error with %q and no body", status, body, err, tc.wantErr)
				}
				return
			}
			if err != nil || status != http.StatusOK || string(body) != "0123456789" {
				t.Fatalf("status %d, body %q, err = %v; want the body", status, body, err)
			}
		})
	}
}

// TestCallDaemon_KeepsCredentialsFromRedirectTarget checks that a redirect is an error and that the
// credentials never reach the server it points to.
func TestCallDaemon_KeepsCredentialsFromRedirectTarget(t *testing.T) {
	target := newDaemonServer(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("redirect target was contacted (mine key sent: %v)", r.Header.Get("X-Mine-Key") != "")
	})
	srv := newDaemonServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	})

	_, err := fetchBlockTemplate(t.Context(), srv.Client(), srv.URL, "minekey", "user", "pass")
	if err == nil || !strings.Contains(err.Error(), "HTTP 307") || !strings.Contains(err.Error(), target.URL) {
		t.Fatalf("err = %v, want one that names the redirect target", err)
	}
}

func TestDecodeMempool(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       int // -1 means an error
	}{
		{"empty array", `[]`, 0},
		{"array", `[{"sender":"a"},{"sender":"b"}]`, 2},
		{"object", `{"transactions":[{"sender":"a"}]}`, 1},
		{"object without transactions", `{"status":"error","message":"x"}`, -1},
		{"not json", `<html>`, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			txs, err := decodeMempool([]byte(tc.body))
			if (err != nil) != (tc.want < 0) || (err == nil && len(txs) != tc.want) {
				t.Fatalf("%d transactions, err = %v; want %d", len(txs), err, tc.want)
			}
		})
	}
}
