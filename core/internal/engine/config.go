package engine

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Config is the on-disk account configuration. The field names intentionally
// match the well-known usque config.json layout so a config produced by one
// tool can be read by the other. It contains secrets (private key, access
// token): keep the file in app-private storage with 0600 permissions.
type Config struct {
	PrivateKey     string `json:"private_key"`      // base64 SEC1 DER ECDSA P-256 private key
	EndpointV4     string `json:"endpoint_v4"`      // MASQUE endpoint IPv4 (from registration)
	EndpointV6     string `json:"endpoint_v6"`      // MASQUE endpoint IPv6 (from registration)
	EndpointH2V4   string `json:"endpoint_h2_v4"`   // HTTP/2 endpoint IPv4
	EndpointH2V6   string `json:"endpoint_h2_v6"`   // HTTP/2 endpoint IPv6 (unused)
	EndpointPubKey string `json:"endpoint_pub_key"` // PEM SPKI of the endpoint, pinned in TLS
	ID             string `json:"id"`               // device registration id
	AccessToken    string `json:"access_token"`     // bearer token for the device API
	IPv4           string `json:"ipv4"`             // tunnel IPv4 address assigned by WARP
	IPv6           string `json:"ipv6"`             // tunnel IPv6 address assigned by WARP
	License        string `json:"license,omitempty"`
	AccountType    string `json:"account_type,omitempty"`
}

const (
	DefaultH2EndpointV4 = "162.159.198.2"
	DefaultEndpointV6   = "2606:4700:103::2"
)

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if c.PrivateKey == "" || c.IPv4 == "" {
		return nil, errors.New("config is incomplete, register first")
	}
	if c.EndpointH2V4 == "" {
		c.EndpointH2V4 = DefaultH2EndpointV4
	}
	if c.EndpointV4 == "" {
		c.EndpointV4 = DefaultH2EndpointV4
	}
	if c.EndpointV6 == "" {
		c.EndpointV6 = DefaultEndpointV6
	}
	if c.EndpointH2V6 == "" {
		c.EndpointH2V6 = c.EndpointV6
	}
	return &c, nil
}

func (c *Config) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (c *Config) ECPrivateKey() (*ecdsa.PrivateKey, error) {
	der, err := base64.StdEncoding.DecodeString(c.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("decode private key: %w", err)
	}
	return x509.ParseECPrivateKey(der)
}

func (c *Config) EndpointPublicKey() (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(c.EndpointPubKey))
	if block == nil {
		return nil, errors.New("endpoint public key is not valid PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse endpoint public key: %w", err)
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("endpoint public key is not ECDSA")
	}
	return ecPub, nil
}

// Summary returns a JSON description of the account that is safe to show in
// a UI: no private key, no access token.
func (c *Config) Summary() string {
	m := map[string]string{
		"id":           c.ID,
		"ipv4":         c.IPv4,
		"ipv6":         c.IPv6,
		"endpoint":     c.EndpointH2V4,
		"endpoint_v4":  EndpointHost(c, Options{Transport: "h2", IPVersion: 4}),
		"endpoint_v6":  EndpointHost(c, Options{Transport: "h2", IPVersion: 6}),
		"account_type": c.AccountType,
	}
	if c.License != "" {
		m["license"] = maskLicense(c.License)
	}
	data, _ := json.Marshal(m)
	return string(data)
}

func maskLicense(s string) string {
	if len(s) <= 8 {
		return "********"
	}
	return s[:4] + "-****-****-" + s[len(s)-4:]
}
