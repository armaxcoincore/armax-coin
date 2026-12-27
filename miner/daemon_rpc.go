package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/armaxcoincore/armax-coin/core"
	"github.com/armaxcoincore/armax-coin/internal/rpcauth"
)

// Largest daemon responses the miner reads. Templates, mined blocks and the mempool carry up to a
// full block of transactions as JSON; everything else is small.
const (
	maxBlockResponseBytes  = 16 << 20
	maxStatusResponseBytes = 1 << 20
)

var errNodeSyncing = errors.New("node is still synchronizing blockchain")

// daemonAuth holds the credentials for one daemon. Empty fields are not sent.
type daemonAuth struct {
	mineKey string
	user    string
	pass    string
}

// callDaemon sends one RPC request to an armcoind and returns the HTTP status and the body. Every
// daemon request of armminer goes through it so that all responses meet the same rules:
//
//   - the daemon must report the active network in X-Network-ID, which every armcoind sets on all
//     responses. Work from another network, or from a server that is not an armcoind, is refused;
//   - redirects are not followed, because the credentials belong to the configured daemon only;
//   - a body above maxBody bytes is an error, not a silently truncated document.
//
// The caller decides what a status other than 200 means.
func callDaemon(ctx context.Context, client *http.Client, method, rawURL string, payload []byte, auth daemonAuth, maxBody int64) (int, []byte, error) {
	var reqBody io.Reader
	if payload != nil {
		reqBody = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, reqBody)
	if err != nil {
		return 0, nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if err := rpcauth.SetMineKey(req, auth.mineKey); err != nil {
		return 0, nil, err
	}
	if auth.user != "" && auth.pass != "" {
		if err := rpcauth.SetBasicAuth(req, auth.user, auth.pass); err != nil {
			return 0, nil, err
		}
	}

	direct := *client
	direct.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := direct.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	if loc := resp.Header.Get("Location"); loc != "" && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return resp.StatusCode, nil, fmt.Errorf("daemon redirects to %q (HTTP %d); set -daemon to the final address", rpcauth.SanitizeURL(loc), resp.StatusCode)
	}
	netID := strings.TrimSpace(resp.Header.Get("X-Network-ID"))
	if netID == "" {
		return resp.StatusCode, nil, fmt.Errorf("server did not report X-Network-ID (HTTP %d); it is not an armcoind of %s", resp.StatusCode, core.NetworkID())
	}
	if !strings.EqualFold(netID, core.NetworkID()) {
		return resp.StatusCode, nil, fmt.Errorf("daemon runs network %q, but this miner is set to %s (HTTP %d)", netID, core.NetworkID(), resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("read daemon response: %w", err)
	}
	if int64(len(body)) > maxBody {
		return resp.StatusCode, nil, fmt.Errorf("daemon response is larger than %d bytes", maxBody)
	}
	return resp.StatusCode, body, nil
}

// queryDaemon is callDaemon for GET endpoints whose only useful answer is HTTP 200.
func queryDaemon(ctx context.Context, client *http.Client, rawURL string, auth daemonAuth, maxBody int64) ([]byte, error) {
	status, body, err := callDaemon(ctx, client, http.MethodGet, rawURL, nil, auth, maxBody)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, daemonStatusError(status, body)
	}
	return body, nil
}

// daemonStatusError describes a response other than 200, with the daemon's own message if it sent
// one.
func daemonStatusError(status int, body []byte) error {
	if msg := daemonMessage(body); msg != "" {
		return fmt.Errorf("%s (HTTP %d)", msg, status)
	}
	return fmt.Errorf("HTTP %d", status)
}

// daemonMessage returns the message field of a JSON status or error body, or "".
func daemonMessage(body []byte) string {
	var res struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &res) != nil {
		return ""
	}
	return res.Message
}

// fetchBlockTemplate queries the daemon for a new mining block candidate. It returns
// errNodeSyncing while the daemon is still catching up with the network.
func fetchBlockTemplate(ctx context.Context, client *http.Client, daemonURL, key, user, pass string) (*BlockTemplate, error) {
	status, body, err := callDaemon(ctx, client, http.MethodGet, daemonURL+"/getblocktemplate", nil,
		daemonAuth{mineKey: key, user: user, pass: pass}, maxBlockResponseBytes)
	if err != nil {
		return nil, err
	}
	if status == http.StatusServiceUnavailable {
		if msg := daemonMessage(body); msg != "" {
			return nil, fmt.Errorf("%w: %s", errNodeSyncing, msg)
		}
		return nil, errNodeSyncing
	}
	if status != http.StatusOK {
		return nil, daemonStatusError(status, body)
	}
	var tmpl BlockTemplate
	if err := json.Unmarshal(body, &tmpl); err != nil {
		return nil, fmt.Errorf("decode block template: %w", err)
	}
	return &tmpl, nil
}

// submitSolvedBlock sends a solved PoW block to the daemon node via /block/submit
func submitSolvedBlock(client *http.Client, daemonURL string, block core.Block, key, user, pass string) (*SubmitBlockResponse, error) {
	payload, err := json.Marshal(block)
	if err != nil {
		return nil, err
	}
	status, body, err := callDaemon(context.Background(), client, http.MethodPost, daemonURL+"/block/submit", payload,
		daemonAuth{mineKey: key, user: user, pass: pass}, maxStatusResponseBytes)
	if err != nil {
		return nil, err
	}
	var res SubmitBlockResponse
	decodeErr := json.Unmarshal(body, &res)
	if status != http.StatusOK {
		if res.Message != "" {
			return &res, fmt.Errorf("%s (HTTP %d)", res.Message, status)
		}
		return &res, fmt.Errorf("rejected with HTTP %d", status)
	}
	if decodeErr != nil {
		return nil, fmt.Errorf("decode submit response: %w", decodeErr)
	}
	return &res, nil
}

// decodeMempool reads the /mempool response, which is a plain transaction array or an object with
// a transactions field.
func decodeMempool(body []byte) ([]core.Transaction, error) {
	var txs []core.Transaction
	arrayErr := json.Unmarshal(body, &txs)
	if arrayErr == nil {
		return txs, nil
	}
	var wrapped struct {
		Transactions *[]core.Transaction `json:"transactions"`
	}
	if json.Unmarshal(body, &wrapped) != nil || wrapped.Transactions == nil {
		return nil, fmt.Errorf("decode mempool: %w", arrayErr)
	}
	return *wrapped.Transactions, nil
}
