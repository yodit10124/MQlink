package engine

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Cloudflare WARP device API. Registration is anonymous: first a device is
// created with a throwaway WireGuard key (that is how the official Android
// app starts out), then an ECDSA P-256 key is enrolled and the tunnel type
// is switched to MASQUE. The response carries the tunnel addresses and the
// endpoint public key we pin later.
const (
	apiBase    = "https://api.cloudflareclient.com"
	apiVersion = "v0a4471"
)

var apiHeaders = map[string]string{
	"User-Agent":        "WARP for Android",
	"CF-Client-Version": "a-6.35-4471",
	"Content-Type":      "application/json; charset=UTF-8",
}

type accountData struct {
	ID      string `json:"id"`
	Token   string `json:"token,omitempty"`
	Account struct {
		AccountType string `json:"account_type,omitempty"`
		License     string `json:"license,omitempty"`
		WarpPlus    bool   `json:"warp_plus,omitempty"`
	} `json:"account"`
	Config struct {
		Peers []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"endpoint"`
		} `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

func apiClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
		},
	}
}

func apiCall(method, path, token string, body any) (*accountData, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, apiBase+"/"+apiVersion+path, reader)
	if err != nil {
		return nil, err
	}
	for k, v := range apiHeaders {
		req.Header.Set(k, v)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := apiClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cloudflare api %s %s: http %d: %s",
			method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var out accountData
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("decode api response: %w", err)
	}
	return &out, nil
}

func randomBase64(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Register creates a fresh anonymous WARP account, enrolls a new MASQUE
// device key, and saves the resulting config to configPath.
func Register(configPath, model, deviceName string) (*Config, error) {
	if model == "" {
		model = "PC"
	}
	wgKey, err := randomBase64(32)
	if err != nil {
		return nil, err
	}
	serial, err := randomHex(8)
	if err != nil {
		return nil, err
	}
	regBody := map[string]string{
		"key":           wgKey,
		"install_id":    "",
		"fcm_token":     "",
		"tos":           time.Now().Format("2006-01-02T15:04:05.000-07:00"),
		"model":         model,
		"serial_number": serial,
		"os_version":    "",
		"key_type":      "curve25519",
		"tunnel_type":   "wireguard",
		"locale":        "en_US",
	}
	account, err := apiCall(http.MethodPost, "/reg", "", regBody)
	if err != nil {
		return nil, fmt.Errorf("register device: %w", err)
	}
	if account.ID == "" || account.Token == "" {
		return nil, fmt.Errorf("register device: response missing id/token")
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	enrollBody := map[string]string{
		"key":         base64.StdEncoding.EncodeToString(pubDER),
		"key_type":    "secp256r1",
		"tunnel_type": "masque",
	}
	if deviceName != "" {
		enrollBody["name"] = deviceName
	}
	updated, err := apiCall(http.MethodPatch, "/reg/"+account.ID, account.Token, enrollBody)
	if err != nil {
		return nil, fmt.Errorf("enroll masque key: %w", err)
	}
	if len(updated.Config.Peers) == 0 {
		return nil, fmt.Errorf("enroll masque key: response has no peer")
	}
	peer := updated.Config.Peers[0]
	cfg := &Config{
		PrivateKey:     base64.StdEncoding.EncodeToString(privDER),
		EndpointV4:     stripEndpointPort(peer.Endpoint.V4),
		EndpointV6:     stripEndpointPort(peer.Endpoint.V6),
		EndpointH2V4:   DefaultH2EndpointV4,
		EndpointH2V6:   stripEndpointPort(peer.Endpoint.V6),
		EndpointPubKey: peer.PublicKey,
		ID:             updated.ID,
		AccessToken:    account.Token,
		IPv4:           updated.Config.Interface.Addresses.V4,
		IPv6:           updated.Config.Interface.Addresses.V6,
		License:        updated.Account.License,
		AccountType:    updated.Account.AccountType,
	}
	if cfg.ID == "" {
		cfg.ID = account.ID
	}
	if err := cfg.Save(configPath); err != nil {
		return nil, fmt.Errorf("save config: %w", err)
	}
	return cfg, nil
}

// ApplyLicense binds a WARP+ license key to the registered device.
func ApplyLicense(configPath, license string) (*Config, error) {
	cfg, err := LoadConfig(configPath)
	if err != nil {
		return nil, err
	}
	license = strings.TrimSpace(license)
	if license == "" {
		return nil, fmt.Errorf("license is empty")
	}
	if _, err := apiCall(http.MethodPut, "/reg/"+cfg.ID+"/account", cfg.AccessToken,
		map[string]string{"license": license}); err != nil {
		return nil, fmt.Errorf("bind license: %w", err)
	}
	cfg.License = license
	if err := cfg.Save(configPath); err != nil {
		return nil, err
	}
	return cfg, nil
}

// stripEndpointPort turns "162.159.198.2:0" into "162.159.198.2" and
// "[2606:4700:103::2]:0" into "2606:4700:103::2".
func stripEndpointPort(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") {
		if i := strings.Index(s, "]"); i > 0 {
			return s[1:i]
		}
		return s
	}
	if i := strings.LastIndex(s, ":"); i > 0 {
		return s[:i]
	}
	return s
}
