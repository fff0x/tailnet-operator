package broker

import (
	"testing"
	"time"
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
	if s.Approve("prod-2", "key-a", true) || s.Withdraw("prod-2") || s.Encode() != "" {
		t.Fatal("an empty state approved or withdrew something")
	}
	if !s.Request("prod-2", "key-a", now) || s.Request("prod-2", "key-a", now.Add(time.Minute)) {
		t.Fatal("a request must be recorded once")
	}
	if s.Approve("prod-2", "key-b", true) || s.Approve("prod-3", "key-a", true) || s.Approve("prod-2", "", true) {
		t.Fatal("approved a key that was not requested")
	}
	if !s.Approve("prod-2", "key-a", false) || s["prod-2"].First != "key-a" || s["prod-2"].Approved != "" {
		t.Fatalf("first approval: %+v", s["prod-2"])
	}
	s = ParseState(s.Encode()) // what the next reader sees
	if got := s["prod-2"]; got.Requested != "key-a" || got.RequestedAt == nil || !got.RequestedAt.Equal(now.Truncate(time.Second)) {
		t.Fatalf("after a round trip: %+v", got)
	}
	if !s.Approve("prod-2", "key-a", true) || s["prod-2"] != (KeyState{Approved: "key-a"}) {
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
	if got := ParseState("{not json"); len(got) != 0 {
		t.Fatalf("a broken annotation approves %v", got)
	}
}
