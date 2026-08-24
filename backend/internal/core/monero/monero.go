package monero

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Client is a minimal JSON-RPC client for talking to monero-wallet-rpc.
type Client struct {
	Endpoint   string
	HTTPClient *http.Client
	localhost  bool // Whether endpoint is localhost (security check)
}

// isLocalhost checks if a URL points to localhost.
func isLocalhost(endpoint string) bool {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return false
	}

	host := parsed.Hostname()

	// Check for localhost variants
	if host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "monero-wallet" {
		return true
	}

	// Check for 127.0.0.0/8 range
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}

	// Check for .local or .localhost TLDs
	if strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".localhost") {
		return true
	}

	return false
}

// getTorSocksAddress returns the Tor SOCKS address from environment or default.
func getTorSocksAddress() string {
	if addr := os.Getenv("SHADOW_VAULT_TOR_SOCKS"); addr != "" {
		return addr
	}
	return "127.0.0.1:9050"
}

// NewClient constructs a new Monero RPC client. Endpoint should point to
// monero-wallet-rpc (e.g. http://127.0.0.1:18083/json_rpc).
func NewClient(endpoint string) *Client {
	// Security check: warn if endpoint is not localhost
	localhost := isLocalhost(endpoint)
	if !localhost && endpoint != "" {
		log.Printf("⚠️  SECURITY WARNING: Monero RPC endpoint '%s' is not localhost! "+
			"Set SHADOW_VAULT_MONERO_RPC_ENDPOINT to a localhost address for production.", endpoint)
	}

	if localhost {
		log.Printf("Monero RPC: Using direct connection for local endpoint: %s", endpoint)
	}

	client := &Client{
		Endpoint:  endpoint,
		localhost: localhost,
	}

	// Create a dedicated transport (do NOT mutate http.DefaultTransport)
	transport := &http.Transport{
		Proxy:                 nil, // No proxy for direct internal Docker networking
		MaxIdleConns:          10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
	}

	client.HTTPClient = &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
	}

	return client
}

// WalletStatus is a compact view of wallet health for the UI.
type WalletStatus struct {
	Height          uint64 `json:"height"`
	Balance         uint64 `json:"balance"`
	UnlockedBalance uint64 `json:"unlocked_balance"`
	Reachable       bool   `json:"reachable"`
	Error           string `json:"error,omitempty"`
}

type rpcRequest struct {
	JSONRPC string      `json:"jsonrpc"`
	ID      string      `json:"id"`
	Method  string      `json:"method"`
	Params  interface{} `json:"params,omitempty"`
}

type rpcResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// GetStatus queries monero-wallet-rpc for basic height and balance data.
func (c *Client) GetStatus(ctx context.Context) (WalletStatus, error) {
	status := WalletStatus{}

	if c == nil || c.Endpoint == "" {
		status.Error = "monero endpoint not configured"
		return status, fmt.Errorf("monero endpoint not configured")
	}

	type balanceResult struct {
		Balance         uint64 `json:"balance"`
		UnlockedBalance uint64 `json:"unlocked_balance"`
	}
	type heightResult struct {
		Height uint64 `json:"height"`
	}

	var (
		balRes balanceResult
		hRes   heightResult
	)

	if err := c.call(ctx, "get_balance", nil, &balRes); err != nil {
		status.Error = err.Error()
		return status, fmt.Errorf("failed to get balance: %w", err)
	}
	if err := c.call(ctx, "get_height", nil, &hRes); err != nil {
		status.Error = err.Error()
		return status, fmt.Errorf("failed to get height: %w", err)
	}

	status.Balance = balRes.Balance
	status.UnlockedBalance = balRes.UnlockedBalance
	status.Height = hRes.Height
	status.Reachable = true
	return status, nil
}

// GetBalance returns the balance and unlocked balance for a specific account and subaddresses.
func (c *Client) GetBalance(ctx context.Context, accountIndex uint64, subaddrIndices []uint64) (uint64, uint64, error) {
	req := map[string]interface{}{
		"account_index":   accountIndex,
		"subaddr_indices": subaddrIndices,
	}

	resp := struct {
		Balance         uint64 `json:"balance"`
		UnlockedBalance uint64 `json:"unlocked_balance"`
	}{}

	if err := c.call(ctx, "get_balance", req, &resp); err != nil {
		return 0, 0, err
	}

	return resp.Balance, resp.UnlockedBalance, nil
}

// IsConfigured returns true if the client has a non-empty endpoint configured.
func (c *Client) IsConfigured() bool {
	return c != nil && c.Endpoint != ""
}

// GetExchangeRate fetches the current XMR/USD exchange rate from a public API.
func (c *Client) GetExchangeRate(ctx context.Context) (float64, error) {
	apis := []string{
		"https://api.coingecko.com/api/v3/simple/price?ids=monero&vs_currencies=usd",
		"https://api.kraken.com/0/public/Ticker?pair=XMRUSD",
	}

	publicClient := &http.Client{Timeout: 15 * time.Second}

	for _, apiURL := range apis {
		req, err := http.NewRequestWithContext(ctx, "GET", apiURL, nil)
		if err != nil {
			continue
		}

		resp, err := publicClient.Do(req)
		if err != nil {
			continue
		}

		result, parseErr := func() (map[string]interface{}, error) {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return nil, fmt.Errorf("status %d", resp.StatusCode)
			}
			var r map[string]interface{}
			err := json.NewDecoder(resp.Body).Decode(&r)
			return r, err
		}()
		if parseErr != nil || result == nil {
			continue
		}

		if moneroData, ok := result["monero"].(map[string]interface{}); ok {
			if usd, ok := moneroData["usd"].(float64); ok && usd > 0 {
				return usd, nil
			}
		}

		if resultData, ok := result["result"].(map[string]interface{}); ok {
			for _, v := range resultData {
				if ticker, ok := v.(map[string]interface{}); ok {
					if c, ok := ticker["c"].([]interface{}); ok && len(c) > 0 {
						if price, ok := c[0].(string); ok {
							if rate, err := strconv.ParseFloat(price, 64); err == nil && rate > 0 {
								return rate, nil
							}
						}
					}
				}
			}
		}
	}

	return 0, fmt.Errorf("failed to fetch exchange rate from all APIs")
}

func (c *Client) call(ctx context.Context, method string, params interface{}, out interface{}) error {
	reqBody, _ := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      "shadow-vault",
		Method:  method,
		Params:  params,
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	log.Printf("DEBUG: Calling monero RPC method=%s endpoint=%s", method, c.Endpoint)
	resp, err := httpClient.Do(req)
	if err != nil {
		log.Printf("DEBUG: monero RPC call failed: %v", err)
		return err
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("monero rpc returned status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	var rpcResp rpcResponse
	if err := json.Unmarshal(bodyBytes, &rpcResp); err != nil {
		snippet := string(bodyBytes)
		if len(snippet) > 100 {
			snippet = snippet[:100] + "..."
		}
		return fmt.Errorf("failed to decode monero rpc response: %v (raw: %q)", err, snippet)
	}
	if rpcResp.Error != nil {
		return fmt.Errorf("monero rpc error %d: %s", rpcResp.Error.Code, rpcResp.Error.Message)
	}
	if out != nil && len(rpcResp.Result) > 0 {
		if err := json.Unmarshal(rpcResp.Result, out); err != nil {
			return err
		}
	}
	return nil
}

// CreateSubaddress generates a new subaddress for receiving payments.
func (c *Client) CreateSubaddress(ctx context.Context, accountIndex uint64, label string) (uint64, string, error) {
	req := map[string]interface{}{
		"account_index": accountIndex,
		"label":         label,
	}
	var resp struct {
		AddressIndex uint64 `json:"address_index"`
		Address      string `json:"address"`
	}
	if err := c.call(ctx, "create_address", req, &resp); err != nil {
		return 0, "", err
	}
	return resp.AddressIndex, resp.Address, nil
}

// GetTransfers returns incoming transfers for a specific subaddress index.
func (c *Client) GetTransfers(ctx context.Context, accountIndex uint64, subaddrIndices []uint64, minConfirmations uint64) ([]uint64, error) {
	req := map[string]interface{}{
		"account_index":     accountIndex,
		"subaddr_indices":   subaddrIndices,
		"min_confirmations": minConfirmations,
		"in":                true,
		"pool":              true,
	}
	var resp struct {
		In []struct {
			Amount        uint64 `json:"amount"`
			Confirmations int64  `json:"confirmations"`
		} `json:"in"`
	}
	if err := c.call(ctx, "get_transfers", req, &resp); err != nil {
		return nil, fmt.Errorf("failed to get transfers: %w", err)
	}

	var amounts []uint64
	for _, tx := range resp.In {
		amounts = append(amounts, tx.Amount)
	}
	return amounts, nil
}

// SweepTo transfers all unlocked balance of a subaddress index to a destination address.
func (c *Client) SweepTo(ctx context.Context, accountIndex uint64, subaddrIndices []uint64, destination string) (string, error) {
	req := map[string]interface{}{
		"account_index":   accountIndex,
		"subaddr_indices": subaddrIndices,
		"address":         destination,
		"priority":        1,
		"unlock_time":     0,
		"get_tx_keys":     true,
		"do_not_relay":    false,
		"get_tx_hex":      false,
		"get_tx_metadata": false,
	}
	type respType struct {
		TxHashList []string `json:"tx_hash_list"`
	}
	var resp respType
	if err := c.call(ctx, "sweep_all", req, &resp); err != nil {
		return "", err
	}
	if len(resp.TxHashList) > 0 {
		return resp.TxHashList[0], nil
	}
	return "", nil
}
