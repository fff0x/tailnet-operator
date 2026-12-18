package headscale

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestPrefixOf(t *testing.T) {
	for _, tt := range []struct{ name, input, want string }{
		{"legacy-key", "abcdefg.secret", "abcdefg"},
		{"legacy-display", "abcdefg***", "abcdefg"},
		{"bare", "abcdefg", "abcdefg"},
		{"modern-key", "hskey-api-ab-cd_12EFgh-private-value", "ab-cd_12EFgh"},
		{"modern-display", "hskey-api-ab-cd_12EFgh-***", "ab-cd_12EFgh"},
		{"modern-prefix", "hskey-api-ab-cd_12EFgh", "ab-cd_12EFgh"},
		{"short-modern", "hskey-api-secret", ""},
		{"invalid-separator", "hskey-api-ab-cd_12EFgh.secret", ""},
		{"invalid-prefix", "hskey-api-!b-cd_12EFgh-secret", ""},
		{"unknown-format", "future-format-private-token-value", ""},
		{"unknown-dotted", "future-private-token.secret-part", ""},
		{"invalid-legacy", "abc!efg.secret", ""},
		{"empty-legacy", ".secret", ""},
		{"invalid-bare", "invalid!char", ""},
		{"empty", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := PrefixOf(tt.input); got != tt.want {
				t.Fatal("unexpected API-key prefix")
			}
		})
	}
}

// The client takes no redirect for an answer: a control server that moves the API is an error,
// and the token never reaches the target of the redirect.
func TestClientFollowsNoRedirect(t *testing.T) {
	var target atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { target.Add(1) }))
	t.Cleanup(elsewhere.Close)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	if _, err := New(srv.URL, "synthetic-token").ListUsers(context.Background()); err == nil {
		t.Fatal("a redirect was taken for an answer")
	}
	if target.Load() != 0 {
		t.Errorf("the target of the redirect saw %d requests", target.Load())
	}
}
