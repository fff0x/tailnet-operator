package console

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"
)

const (
	sessionCookie = "__Host-tsunaro-session"
	loginCookie   = "__Host-tsunaro-login"
	// An admin session is the short one: it may write grants and read the audit log.
	adminSessionTTL = 15 * time.Minute
	userSessionTTL  = time.Hour
	loginTTL        = 10 * time.Minute
)

func sessionTTL(role string) time.Duration {
	if role == roleAdmin {
		return adminSessionTTL
	}
	return userSessionTTL
}

// endedSessions holds the cookies of persons who signed out, until they would expire anyway. A
// restart empties it and ends every session with it, because the session key is new.
// ponytail: one entry of 56 bytes per sign-out, for an hour, without a cap; each needs a sign-in
// at the identity provider. A cap with its own refusal would bound it.
type endedSessions struct {
	mu   sync.Mutex
	seen map[[sha256.Size]byte]time.Time // the bytes of a cookie value to the moment it expires on its own
}

// sealedBytes reads a sealed value. base64 has several texts for the same bytes; what opens a
// session and what bars it must read them alike.
func sealedBytes(token string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(token)
}

// end bars value until, and forgets what expired before now. A value that is no sealed value
// opens nothing, so there is nothing to bar.
func (e *endedSessions) end(value string, until, now time.Time) {
	raw, err := sealedBytes(value)
	if err != nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.seen == nil {
		e.seen = map[[sha256.Size]byte]time.Time{}
	}
	for k, t := range e.seen {
		if !t.After(now) {
			delete(e.seen, k)
		}
	}
	e.seen[sha256.Sum256(raw)] = until
}

func (e *endedSessions) has(value string, now time.Time) bool {
	raw, err := sealedBytes(value)
	if err != nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	t, ok := e.seen[sha256.Sum256(raw)]
	return ok && t.After(now)
}

var errSealed = errors.New("sealed value is invalid or expired")

// sealer encrypts and authenticates cookie values. The cookie name is the additional data, so a
// value sealed for one cookie never opens as another.
type sealer struct {
	aead cipher.AEAD
	now  func() time.Time
}

// newSealer takes a 32-byte key (AES-256-GCM).
func newSealer(key []byte, now func() time.Time) (*sealer, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errors.New("session key must be 32 bytes")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &sealer{aead: aead, now: now}, nil
}

type envelope struct {
	Exp  int64           `json:"exp"`
	Data json.RawMessage `json:"d"`
}

func (s *sealer) seal(purpose string, v any, ttl time.Duration) (string, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	plain, err := json.Marshal(envelope{Exp: s.now().Add(ttl).Unix(), Data: data})
	if err != nil {
		return "", err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(s.aead.Seal(nonce, nonce, plain, []byte(purpose))), nil
}

func (s *sealer) open(purpose, token string, v any) error {
	raw, err := sealedBytes(token)
	if err != nil || len(raw) < s.aead.NonceSize() {
		return errSealed
	}
	n := s.aead.NonceSize()
	plain, err := s.aead.Open(nil, raw[:n], raw[n:], []byte(purpose))
	if err != nil {
		return errSealed
	}
	var env envelope
	if json.Unmarshal(plain, &env) != nil || s.now().Unix() >= env.Exp {
		return errSealed
	}
	if json.Unmarshal(env.Data, v) != nil {
		return errSealed
	}
	return nil
}

// setCookie writes a sealed host-only cookie; the __Host- prefix requires Secure and Path=/.
func (s *sealer) setCookie(w http.ResponseWriter, name string, v any, ttl time.Duration) error {
	value, err := s.seal(name, v, ttl)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: int(ttl / time.Second),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	return nil
}

func (s *sealer) readCookie(r *http.Request, name string, v any) error {
	c, err := r.Cookie(name)
	if err != nil {
		return errSealed
	}
	return s.open(name, c.Value, v)
}

func clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}
