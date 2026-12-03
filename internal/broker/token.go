// Package broker lets a hub operator carry out Headscale calls for its spokes. A spoke holds no
// Headscale API key. It signs a request with an Ed25519 key of its own, the hub's admins approve
// that key once, and the hub hands out short-lived tokens that are good for the spoke's own tags
// only.
package broker

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
)

// Claims is what a token says: which spoke of which tailnet it is for, the key the spoke proved
// when it got the token, and when the token ends (Unix seconds).
type Claims struct {
	Tailnet string `json:"t"`
	Spoke   string `json:"s"`
	Key     string `json:"k"`
	Expires int64  `json:"e"`
}

const tokenVersion = "v1"

var b64 = base64.RawURLEncoding

func tokenMAC(secret []byte, body string) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(body))
	return mac.Sum(nil)
}

// Issue returns a token for c. The hub keeps no record of it: the HMAC with the hub's secret is
// the proof, so every replica verifies a token that another replica issued.
func Issue(secret []byte, c Claims) string {
	payload, _ := json.Marshal(c) // a struct of strings and one integer always encodes
	body := tokenVersion + "." + b64.EncodeToString(payload)
	return body + "." + b64.EncodeToString(tokenMAC(secret, body))
}

// Verify returns the claims of a token that secret issued and that has not ended at now.
func Verify(secret []byte, token string, now time.Time) (Claims, bool) {
	var c Claims
	i := strings.LastIndexByte(token, '.')
	if len(secret) == 0 || i < 0 {
		return c, false
	}
	body := token[:i]
	mac, err := b64.DecodeString(token[i+1:])
	if err != nil || !hmac.Equal(mac, tokenMAC(secret, body)) {
		return c, false
	}
	encoded, ok := strings.CutPrefix(body, tokenVersion+".")
	if !ok {
		return c, false
	}
	payload, err := b64.DecodeString(encoded)
	if err != nil || json.Unmarshal(payload, &c) != nil || !now.Before(time.Unix(c.Expires, 0)) {
		return Claims{}, false
	}
	return c, true
}
