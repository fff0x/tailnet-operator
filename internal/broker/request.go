package broker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"filippo.io/edwards25519"
)

const (
	// SignatureHeader carries the spoke's signature of a token request.
	SignatureHeader = "X-Tsunaro-Signature"
	// MaxSkew is how far the time in a token request may be from the hub's clock.
	MaxSkew = 2 * time.Minute
	// maxBody bounds every request body the hub reads and every answer the spoke reads.
	maxBody = 64 << 10
)

// TokenRequest is the signed body of a token request.
type TokenRequest struct {
	Time time.Time `json:"time"`
}

// TokenResponse is the hub's answer to an approved spoke.
type TokenResponse struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// NewKey returns the seed of a new Ed25519 key. The seed is the private part.
func NewKey() ([]byte, error) {
	seed := make([]byte, ed25519.SeedSize)
	_, err := rand.Read(seed)
	return seed, err
}

// PublicKey is the public part of seed as the spoke publishes it; "" for a seed of wrong size.
func PublicKey(seed []byte) string {
	if len(seed) != ed25519.SeedSize {
		return ""
	}
	return base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
}

// orderMinusOne is the order of the prime-order group of Ed25519, less one.
var orderMinusOne = func() *edwards25519.Scalar {
	one, _ := edwards25519.NewScalar().SetCanonicalBytes(append([]byte{1}, make([]byte, 31)...))
	return edwards25519.NewScalar().Negate(one)
}()

// decodeKey returns the key of a published text, nil for a text that is no key. A key is the
// canonical encoding of a point of the prime-order group other than the neutral point: the
// points an honest spoke publishes. For a point outside of it somebody without the private part
// can make a signature that crypto/ed25519 accepts; for the neutral point, one for every text.
func decodeKey(public string) ed25519.PublicKey {
	key, err := base64.StdEncoding.DecodeString(public)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil
	}
	p, err := new(edwards25519.Point).SetBytes(key)
	if err != nil || !bytes.Equal(p.Bytes(), key) {
		return nil
	}
	neutral := edwards25519.NewIdentityPoint()
	times := new(edwards25519.Point).ScalarMult(orderMinusOne, p)
	if p.Equal(neutral) == 1 || times.Add(times, p).Equal(neutral) != 1 {
		return nil
	}
	return key
}

// KeyID is the fingerprint of a published key, in the form OpenSSH prints: admins compare it
// between the spoke's status and the hub's console. "" for a text that is no key.
func KeyID(public string) string {
	key := decodeKey(public)
	if key == nil {
		return ""
	}
	sum := sha256.Sum256(key)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// signed is what the signature covers. Each name carries its length, so no two triples of
// tailnet, spoke and body give the same text.
func signed(tailnet, spoke string, body []byte) []byte {
	return fmt.Appendf(nil, "tsunaro-hub-token-v1\n%d:%s\n%d:%s\n%s", len(tailnet), tailnet, len(spoke), spoke, body)
}

// Sign signs a token request body for one spoke of one tailnet.
func Sign(seed []byte, tailnet, spoke string, body []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), signed(tailnet, spoke, body)))
}

// VerifySignature reports whether the holder of the published key signed body for this spoke.
func VerifySignature(public, tailnet, spoke string, body []byte, signature string) bool {
	key := decodeKey(public)
	sig, err := base64.StdEncoding.DecodeString(signature)
	return key != nil && err == nil && ed25519.Verify(key, signed(tailnet, spoke, body), sig)
}

// BaseURL is the address a Headscale client uses for a spoke's calls through the hub.
func BaseURL(hub, tailnet, spoke string) string {
	return strings.TrimRight(hub, "/") + "/v1/tailnets/" + url.PathEscape(tailnet) + "/spokes/" + url.PathEscape(spoke) + "/headscale"
}

// RequestToken asks the hub at hub for a token. It returns the HTTP status with the answer: 200
// with a token, 202 while the hub's admins have not approved the key, 401 when the hub refuses.
// A status of 0 comes with the transport error.
func RequestToken(ctx context.Context, hc *http.Client, hub, tailnet, spoke string, seed []byte, now time.Time) (TokenResponse, int, error) {
	var out TokenResponse
	body, _ := json.Marshal(TokenRequest{Time: now.UTC()})
	endpoint := strings.TrimRight(hub, "/") + "/v1/tailnets/" + url.PathEscape(tailnet) + "/spokes/" + url.PathEscape(spoke) + "/token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return out, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(SignatureHeader, Sign(seed, tailnet, spoke, body))
	resp, err := hc.Do(req)
	if err != nil {
		return out, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out, resp.StatusCode, nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil || json.Unmarshal(raw, &out) != nil || out.Token == "" {
		return TokenResponse{}, http.StatusBadGateway, nil
	}
	return out, http.StatusOK, nil
}
