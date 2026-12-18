package broker

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"testing"
	"time"

	"filippo.io/edwards25519"
)

func TestToken(t *testing.T) {
	secret, now := []byte("0123456789abcdef0123456789abcdef"), time.Unix(1_800_000_000, 0)
	claims := Claims{Tailnet: "corp", Spoke: "prod-2", Key: "SHA256:x", Expires: now.Add(time.Hour).Unix()}
	token := Issue(secret, claims)
	if got, ok := Verify(secret, token, now); !ok || got != claims {
		t.Fatalf("genuine token: %+v %v", got, ok)
	}
	other := Issue(secret, Claims{Tailnet: "corp", Spoke: "prod-3", Key: "SHA256:x", Expires: claims.Expires})
	// The payload of another spoke's token under this token's MAC.
	spliced := other[:len(other)-43] + token[len(token)-43:]
	for name, tc := range map[string]struct {
		secret []byte
		token  string
		now    time.Time
	}{
		"ended":             {secret, token, now.Add(time.Hour)},
		"another secret":    {[]byte("another secret of the same size."), token, now},
		"no secret":         {nil, token, now},
		"changed payload":   {secret, spliced, now},
		"changed signature": {secret, token[:len(token)-1] + "A", now},
		"no signature":      {secret, token[:len(token)-44], now},
		"empty":             {secret, "", now},
		"an API key":        {secret, "hskey-api-abcdefghijkl-secret", now},
	} {
		if got, ok := Verify(tc.secret, tc.token, tc.now); ok {
			t.Errorf("%s: accepted as %+v", name, got)
		}
	}
	if _, ok := Verify(secret, token, now.Add(time.Hour-time.Second)); !ok {
		t.Error("refused one second before the end")
	}
}

func TestSignature(t *testing.T) {
	seed, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := NewKey()
	public, body := PublicKey(seed), []byte(`{"time":"2027-01-15T08:00:00Z"}`)
	sig := Sign(seed, "corp", "prod-2", body)
	if !VerifySignature(public, "corp", "prod-2", body, sig) {
		t.Fatal("own signature refused")
	}
	for name, ok := range map[string]bool{
		"another key":     VerifySignature(PublicKey(other), "corp", "prod-2", body, sig),
		"another spoke":   VerifySignature(public, "corp", "prod-3", body, sig),
		"another tailnet": VerifySignature(public, "lab", "prod-2", body, sig),
		"another body":    VerifySignature(public, "corp", "prod-2", []byte(`{"time":"2027-01-15T09:00:00Z"}`), sig),
		// "corp\nprod-2" must not read as tailnet "corp", spoke "prod-2".
		"shifted parts": VerifySignature(public, "corp\nprod-2", "", body, Sign(seed, "corp", "prod-2\n", body)),
		"no key":        VerifySignature("", "corp", "prod-2", body, sig),
		"no signature":  VerifySignature(public, "corp", "prod-2", body, ""),
	} {
		if ok {
			t.Errorf("%s: accepted", name)
		}
	}
	if id := KeyID(public); len(id) != len("SHA256:")+43 || id == KeyID(PublicKey(other)) {
		t.Errorf("fingerprint %q", id)
	}
	if KeyID("not a key") != "" || PublicKey([]byte("short")) != "" {
		t.Error("a text that is no key has a fingerprint or a public part")
	}
}

func TestState(t *testing.T) {
	now := time.Date(2027, 1, 15, 8, 0, 0, 500, time.UTC)
	s := ParseState("")
	if s.Approve("prod-2", "key-a", true, false) || s.Withdraw("prod-2") || s.Encode() != "" {
		t.Fatal("an empty state approved or withdrew something")
	}
	if !s.Request("prod-2", "key-a", now) || s.Request("prod-2", "key-a", now.Add(time.Minute)) {
		t.Fatal("a request must be recorded once")
	}
	if s.Approve("prod-2", "key-b", true, false) || s.Approve("prod-3", "key-a", true, false) || s.Approve("prod-2", "", true, false) {
		t.Fatal("approved a key that was not requested")
	}
	if !s.Approve("prod-2", "key-a", false, false) || s["prod-2"].First != "key-a" || s["prod-2"].Approved != "" {
		t.Fatalf("first approval: %+v", s["prod-2"])
	}
	s = ParseState(s.Encode()) // what the next reader sees
	if got := s["prod-2"]; got.Requested != "key-a" || got.RequestedAt == nil || !got.RequestedAt.Equal(now.Truncate(time.Second)) {
		t.Fatalf("after a round trip: %+v", got)
	}
	if !s.Approve("prod-2", "key-a", true, false) || s["prod-2"] != (KeyState{Approved: "key-a"}) {
		t.Fatalf("final approval: %+v", s["prod-2"])
	}
	if s.Request("prod-2", "key-a", now) {
		t.Fatal("the approved key was recorded as a request")
	}
	// A new key waits; the approved key stays approved until an admin decides.
	if !s.Request("prod-2", "key-b", now) || s["prod-2"].Approved != "key-a" {
		t.Fatalf("new key: %+v", s["prod-2"])
	}
	if !s.Withdraw("prod-2") || s["prod-2"].Approved != "" || s["prod-2"].Requested != "key-b" || s.Withdraw("prod-2") {
		t.Fatalf("withdrawal: %+v", s["prod-2"])
	}
	// Where two admins must approve, the final approval needs the first one, and a withdrawal
	// between the two takes the first one back.
	if s.Approve("prod-2", "key-b", true, true) || s["prod-2"].Approved != "" {
		t.Fatalf("final approval without a first one: %+v", s["prod-2"])
	}
	if !s.Approve("prod-2", "key-b", false, true) || !s.Withdraw("prod-2") || s.Approve("prod-2", "key-b", true, true) {
		t.Fatalf("final approval after a withdrawn first one: %+v", s["prod-2"])
	}
	if !s.Approve("prod-2", "key-b", false, true) || !s.Request("prod-2", "key-c", now) || s.Approve("prod-2", "key-c", true, true) {
		t.Fatalf("the first approval of one key served another: %+v", s["prod-2"])
	}
	if !s.Approve("prod-2", "key-c", false, true) || !s.Approve("prod-2", "key-c", true, true) || s["prod-2"] != (KeyState{Approved: "key-c"}) {
		t.Fatalf("first and final approval: %+v", s["prod-2"])
	}
	// Only a request newer than the last one answered gets a token, and the final approval keeps
	// that mark, so a request signed before it is too old.
	if !s.Seen("prod-2", now) || s.Seen("prod-2", now) || s.Seen("prod-2", now.Add(-time.Minute)) {
		t.Fatalf("replay register: %+v", s["prod-2"])
	}
	if !s.Seen("prod-2", now.Add(time.Second)) {
		t.Fatalf("a newer request was refused: %+v", s["prod-2"])
	}
	if !s.Seen("prod-2", now.Add(time.Second+time.Nanosecond)) {
		t.Fatalf("a newer request of the same second was refused: %+v", s["prod-2"])
	}
	s = ParseState(s.Encode())
	if last := s["prod-2"].Last; last == nil || !last.Equal(now.Add(time.Second+time.Nanosecond)) {
		t.Fatalf("after a round trip: %v", last)
	}
	if !s.Request("prod-2", "key-d", now) || !s.Approve("prod-2", "key-d", false, true) ||
		!s.Approve("prod-2", "key-d", true, true) || s["prod-2"].Last == nil {
		t.Fatalf("the approval dropped the replay register: %+v", s["prod-2"])
	}
	if s.Seen("prod-2", now) {
		t.Fatalf("a request older than the approval got a token: %+v", s["prod-2"])
	}
	if got := ParseState("{not json"); len(got) != 0 {
		t.Fatalf("a broken annotation approves %v", got)
	}
}

// smallOrder are the eight points of Ed25519 whose order divides eight, in canonical encoding.
var smallOrder = []string{
	"0100000000000000000000000000000000000000000000000000000000000000",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"0000000000000000000000000000000000000000000000000000000000000000",
	"0000000000000000000000000000000000000000000000000000000000000080",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
}

// A key is a point of the prime-order group, in its one encoding. For every other 32 bytes the
// text has no fingerprint, and no signature under it counts.
func TestKeyOutsideTheGroup(t *testing.T) {
	neutral := edwards25519.NewIdentityPoint()
	point := func(raw []byte) *edwards25519.Point {
		t.Helper()
		p, err := new(edwards25519.Point).SetBytes(raw)
		if err != nil {
			t.Fatalf("%x is no point: %v", raw, err)
		}
		return p
	}
	refused := map[string][]byte{}
	var eight *edwards25519.Point
	for _, text := range smallOrder {
		raw, _ := hex.DecodeString(text)
		p := point(raw)
		if !bytes.Equal(p.Bytes(), raw) || new(edwards25519.Point).MultByCofactor(p).Equal(neutral) != 1 {
			t.Fatalf("%s is not the canonical encoding of a point of small order", text)
		}
		if two := new(edwards25519.Point).Add(p, p); new(edwards25519.Point).Add(two, two).Equal(neutral) != 1 {
			eight = p
		}
		refused["small order "+text[:8]+text[62:]] = raw
	}
	if len(refused) != 8 || eight == nil {
		t.Fatalf("%d distinct points of small order, one of order eight: %v", len(refused), eight != nil)
	}
	// The same point in a second encoding: the neutral point with the sign of x set, and with
	// y written as p+1.
	for name, text := range map[string]string{
		"neutral point, sign set": "0100000000000000000000000000000000000000000000000000000000000080",
		"neutral point, y = p+1":  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	} {
		raw, _ := hex.DecodeString(text)
		if p := point(raw); p.Equal(neutral) != 1 || bytes.Equal(p.Bytes(), raw) {
			t.Fatalf("%s is not a second encoding of the neutral point", name)
		}
		refused[name] = raw
	}
	// An honest key plus a point of order eight: of full size, and outside the group.
	seed, _ := NewKey()
	honest, _ := base64.StdEncoding.DecodeString(PublicKey(seed))
	mixed := new(edwards25519.Point).Add(point(honest), eight)
	if new(edwards25519.Point).MultByCofactor(mixed).Equal(neutral) == 1 {
		t.Fatal("the mixed point has small order")
	}
	refused["honest key plus a point of order eight"] = mixed.Bytes()

	// What the check is for: crypto/ed25519 accepts this signature under the neutral point for
	// every text.
	forged := append(neutral.Bytes(), make([]byte, 32)...)
	for _, text := range []string{"one", "another"} {
		if !ed25519.Verify(neutral.Bytes(), signed("corp", "prod-2", []byte(text)), forged) {
			t.Fatalf("the library refuses the forged signature for %q; the vector proves nothing", text)
		}
	}
	for name, raw := range refused {
		public := base64.StdEncoding.EncodeToString(raw)
		if id := KeyID(public); id != "" {
			t.Errorf("%s: fingerprint %q", name, id)
		}
		for _, text := range []string{"one", "another"} {
			if VerifySignature(public, "corp", "prod-2", []byte(text), base64.StdEncoding.EncodeToString(forged)) {
				t.Errorf("%s: forged signature accepted for %q", name, text)
			}
			if VerifySignature(public, "corp", "prod-2", []byte(text), Sign(seed, "corp", "prod-2", []byte(text))) {
				t.Errorf("%s: signature of the honest key accepted for %q", name, text)
			}
		}
	}
	// Honest keys stay keys.
	for range 32 {
		seed, _ := NewKey()
		public := PublicKey(seed)
		if KeyID(public) == "" || !VerifySignature(public, "corp", "prod-2", []byte("one"), Sign(seed, "corp", "prod-2", []byte("one"))) {
			t.Fatalf("honest key %s refused", public)
		}
	}
}
