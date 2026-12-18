package console

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	roleAdmin = "admin"
	roleUser  = "user"
	// adminsOnly is the refusal every admin page gives, with or without access management.
	adminsOnly = "Only console admins read the live policy or another person's access, manage grants, decide requests and read the audit log."
)

// Config is the console's runtime configuration. URL is the public base URL; the IdP redirects to
// URL + "/auth/callback".
type Config struct {
	URL          string
	Issuer       string
	ClientID     string
	ClientSecret string
	Scopes       []string
	AdminGroup   string
	// Empty: every signed-in person is a user.
	UserGroup string
	// OperatorURL is the base URL of the operator's console API; TokenFile holds the projected
	// ServiceAccount token presented to it. The API speaks TLS only, so the URL is an https one
	// and OperatorCAFile holds the certificate of the CA the operator issued itself.
	OperatorURL    string
	TokenFile      string
	OperatorCAFile string
	// AuditDir switches access management on: admins manage TailnetGrants, and every change is
	// first appended to AuditDir/audit.jsonl, whose head the ConfigMap AuditAnchor in Namespace
	// keeps. Empty: the console only reads.
	AuditDir    string
	AuditAnchor string
	Namespace   string
	// FourEyes makes admins request their own grants and extensions: another admin approves
	// them, and a user's request needs two admins.
	FourEyes bool
	// RetentionDays: expired console grants and decided requests are deleted, and pending requests
	// expire, this many days later. 0 deletes nothing; -1 marks an unreadable setting.
	RetentionDays int
	// RequestLimitOpen and RequestLimitRate bound what one person asks for as a user: the
	// requests that wait for a decision, and the requests made within requestWindow. 0 switches
	// a limit off; -1 marks an unreadable setting.
	RequestLimitOpen int
	RequestLimitRate int
	// RequestLimitOpenTotal and RequestLimitRateTotal bound the same two counts over everybody
	// who asks as a user, so no group of accounts fills the queue that one account cannot.
	// 0 switches a limit off; -1 marks an unreadable setting.
	RequestLimitOpenTotal int
	RequestLimitRateTotal int
}

// Validate never echoes the secret.
func (c Config) Validate() error {
	var missing []string
	for name, v := range map[string]string{"URL": c.URL, "issuer": c.Issuer, "client ID": c.ClientID,
		"client secret": c.ClientSecret, "admin group": c.AdminGroup, "operator URL": c.OperatorURL, "token file": c.TokenFile,
		"operator CA file": c.OperatorCAFile} {
		if strings.TrimSpace(v) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return fmt.Errorf("console configuration lacks %s", strings.Join(missing, ", "))
	}
	for name, v := range map[string]string{"URL": c.URL, "issuer": c.Issuer} {
		u, err := url.Parse(v)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("console %s must be an https URL without query or fragment", name)
		}
		// The routes and the __Host- cookie live at "/": the console cannot sit below a path.
		if name == "URL" && u.Path != "" && u.Path != "/" {
			return errors.New("console URL must not have a path")
		}
	}
	if u, err := url.Parse(c.OperatorURL); err != nil || u.Scheme != "https" || u.Host == "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return errors.New("console operator URL must be an https URL without path, query or credentials")
	}
	if c.AuditDir != "" && (strings.TrimSpace(c.AuditAnchor) == "" || strings.TrimSpace(c.Namespace) == "") {
		return errors.New("console access management needs the audit anchor ConfigMap and its namespace")
	}
	if c.FourEyes && c.AuditDir == "" {
		return errors.New("console four-eyes approval needs access management")
	}
	if c.RetentionDays < 0 || c.RetentionDays > 3650 {
		return errors.New("console retention must be a whole number of days from 0 to 3650")
	}
	if c.RetentionDays > 0 && c.AuditDir == "" {
		return errors.New("console retention needs access management")
	}
	if c.RequestLimitOpen < 0 || c.RequestLimitOpen > 1000 || c.RequestLimitRate < 0 || c.RequestLimitRate > 1000 {
		return errors.New("console request limits must be whole numbers from 0 to 1000")
	}
	if c.RequestLimitOpenTotal < 0 || c.RequestLimitOpenTotal > 100000 || c.RequestLimitRateTotal < 0 || c.RequestLimitRateTotal > 100000 {
		return errors.New("console request limits over everybody must be whole numbers from 0 to 100000")
	}
	if !slices.Contains(c.Scopes, oidc.ScopeOpenID) {
		return errors.New("console scopes must contain openid")
	}
	return nil
}

// session is the content of the session cookie. Tokens are not kept.
type session struct {
	Issuer  string `json:"iss"`
	Subject string `json:"sub"`
	Name    string `json:"name"`
	Role    string `json:"role"`
}

type loginState struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	Return   string `json:"return"`
}

type identity struct {
	Subject           string    `json:"sub"`
	Name              string    `json:"name"`
	PreferredUsername string    `json:"preferred_username"`
	Groups            *[]string `json:"groups"`
}

// oidcClient is discovered on the first login, not at start: an unreachable IdP must not keep the
// console from becoming ready.
type oidcClient struct {
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	provider *oidc.Provider
}

type authenticator struct {
	cfg    Config
	seal   *sealer
	client *http.Client
	now    func() time.Time
	mu     sync.Mutex
	oc     *oidcClient
}

func (a *authenticator) ctx(ctx context.Context) context.Context {
	return oidc.ClientContext(ctx, a.client)
}

// signingAlgs are the ID token signatures the console accepts: the asymmetric ones of RFC 7518.
// The discovery document chooses among them and cannot add one.
var signingAlgs = []string{oidc.RS256, oidc.RS384, oidc.RS512, oidc.PS256, oidc.PS384, oidc.PS512, oidc.ES256, oidc.ES384, oidc.ES512}

// acceptedAlgs is what the console accepts of the algorithms a discovery document names. A
// document that names none means RS256, which every provider must support.
func acceptedAlgs(named []string) []string {
	if len(named) == 0 {
		return []string{oidc.RS256}
	}
	var out []string
	for _, alg := range signingAlgs {
		if slices.Contains(named, alg) {
			out = append(out, alg)
		}
	}
	return out
}

// discoveryRefused is why the console does not use a discovery document it could read. The
// text names a field of the document and never a URL, so it may be logged.
type discoveryRefused string

func (e discoveryRefused) Error() string { return "discovery refused: " + string(e) }

// checkDiscovery returns the signature algorithms to accept, and refuses a document with an
// endpoint that is not an absolute https URL. The issuer is https by configuration, but its
// document may name any URL, and the console sends the client secret to the token endpoint, the
// access token to UserInfo, and trusts the keys behind jwks_uri.
func checkDiscovery(p *oidc.Provider) ([]string, error) {
	var doc struct {
		Authorization string   `json:"authorization_endpoint"`
		Token         string   `json:"token_endpoint"`
		JWKS          string   `json:"jwks_uri"`
		UserInfo      string   `json:"userinfo_endpoint"`
		Algs          []string `json:"id_token_signing_alg_values_supported"`
	}
	if err := p.Claims(&doc); err != nil {
		return nil, discoveryRefused("the document does not parse")
	}
	for _, e := range []struct {
		name, value string
		optional    bool
	}{
		{"authorization_endpoint", doc.Authorization, false}, {"token_endpoint", doc.Token, false},
		{"jwks_uri", doc.JWKS, false}, {"userinfo_endpoint", doc.UserInfo, true},
	} {
		if e.value == "" && e.optional {
			continue
		}
		if u, err := url.Parse(e.value); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return nil, discoveryRefused(e.name + " is not an absolute https URL")
		}
	}
	algs := acceptedAlgs(doc.Algs)
	if len(algs) == 0 {
		return nil, discoveryRefused("id_token_signing_alg_values_supported names no algorithm of RS256/384/512, PS256/384/512 or ES256/384/512")
	}
	return algs, nil
}

func (a *authenticator) discover() (*oidcClient, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.oc != nil {
		return a.oc, nil
	}
	// The provider keeps this context for later key fetches, so it must outlive the request.
	p, err := oidc.NewProvider(a.ctx(context.Background()), a.cfg.Issuer)
	if err != nil {
		return nil, err
	}
	// Nothing of a refused document is kept: the next sign-in reads it again.
	algs, err := checkDiscovery(p)
	if err != nil {
		return nil, err
	}
	a.oc = &oidcClient{
		provider: p,
		verifier: p.Verifier(&oidc.Config{ClientID: a.cfg.ClientID, Now: a.now, SupportedSigningAlgs: algs}),
		oauth: oauth2.Config{ClientID: a.cfg.ClientID, ClientSecret: a.cfg.ClientSecret, Endpoint: p.Endpoint(),
			RedirectURL: strings.TrimSuffix(a.cfg.URL, "/") + "/auth/callback", Scopes: a.cfg.Scopes},
	}
	return a.oc, nil
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// safeReturn accepts only a local absolute path; anything else returns to the overview.
func safeReturn(p string) string {
	u, err := url.Parse(p)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || !strings.HasPrefix(p, "/") ||
		strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n") {
		return "/"
	}
	return p
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	oc, err := s.auth.discover()
	if refused := discoveryRefused(""); errors.As(err, &refused) {
		s.log.Info("identity provider discovery refused", "reason", string(refused))
		s.message(w, r, http.StatusServiceUnavailable, "Sign-in unavailable",
			"The console does not accept the configuration that the identity provider publishes. The console log names the reason.")
		return
	}
	if err != nil {
		s.log.Info("identity provider discovery failed")
		s.message(w, r, http.StatusServiceUnavailable, "Sign-in unavailable", "The identity provider cannot be reached. Try again later.")
		return
	}
	st := loginState{Verifier: oauth2.GenerateVerifier(), Return: safeReturn(r.URL.Query().Get("return"))}
	if st.State, err = randomToken(); err == nil {
		st.Nonce, err = randomToken()
	}
	if err == nil {
		err = s.auth.seal.setCookie(w, loginCookie, st, loginTTL)
	}
	if err != nil {
		s.message(w, r, http.StatusInternalServerError, "Sign-in failed", "The console could not start the sign-in.")
		return
	}
	http.Redirect(w, r, oc.oauth.AuthCodeURL(st.State, oidc.Nonce(st.Nonce), oauth2.S256ChallengeOption(st.Verifier)), http.StatusFound)
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	var st loginState
	err := s.auth.seal.readCookie(r, loginCookie, &st)
	clearCookie(w, loginCookie)
	q := r.URL.Query()
	if err != nil || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(st.State)) != 1 || q.Get("code") == "" {
		s.log.Info("sign-in rejected", "result", "state")
		s.message(w, r, http.StatusBadRequest, "Sign-in failed", "The sign-in expired or did not start here. Sign in again.")
		return
	}
	sess, err := s.authenticate(r.Context(), q.Get("code"), st)
	if err != nil {
		s.log.Info("sign-in rejected", "result", "token")
		s.message(w, r, http.StatusUnauthorized, "Sign-in failed", "The identity provider's answer could not be verified. Sign in again.")
		return
	}
	if sess.Role == "" {
		s.log.Info("sign-in rejected", "result", "no role")
		s.message(w, r, http.StatusForbidden, "No access", "Your account is in neither the admin group nor the user group of this console.")
		return
	}
	if err := s.auth.seal.setCookie(w, sessionCookie, sess, sessionTTL(sess.Role)); err != nil {
		s.message(w, r, http.StatusInternalServerError, "Sign-in failed", "The console could not create the session.")
		return
	}
	s.log.Info("signed in", "role", sess.Role)
	http.Redirect(w, r, st.Return, http.StatusFound)
}

func (s *Server) authenticate(ctx context.Context, code string, st loginState) (session, error) {
	oc, err := s.auth.discover()
	if err != nil {
		return session{}, err
	}
	ctx = s.auth.ctx(ctx)
	tok, err := oc.oauth.Exchange(ctx, code, oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return session{}, err
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok {
		return session{}, errors.New("no id_token")
	}
	idt, err := oc.verifier.Verify(ctx, raw)
	if err != nil {
		return session{}, err
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(st.Nonce)) != 1 {
		return session{}, errors.New("nonce mismatch")
	}
	var id identity
	if err := idt.Claims(&id); err != nil {
		return session{}, err
	}
	if id.Groups == nil {
		info, err := oc.provider.UserInfo(ctx, oauth2.StaticTokenSource(tok))
		if err != nil {
			return session{}, err
		}
		if info.Subject != idt.Subject {
			return session{}, errors.New("userinfo subject mismatch")
		}
		var extra identity
		if err := info.Claims(&extra); err != nil {
			return session{}, err
		}
		id.Groups = extra.Groups
	}
	var groups []string
	if id.Groups != nil {
		groups = *id.Groups
	}
	name := id.Name
	if name == "" {
		name = id.PreferredUsername
	}
	return session{Issuer: idt.Issuer, Subject: idt.Subject, Name: name, Role: s.role(groups)}, nil
}

// role: admin includes user; an empty user group admits every signed-in person.
func (s *Server) role(groups []string) string {
	switch {
	case slices.Contains(groups, s.auth.cfg.AdminGroup):
		return roleAdmin
	case s.auth.cfg.UserGroup == "" || slices.Contains(groups, s.auth.cfg.UserGroup):
		return roleUser
	}
	return ""
}

// session opens the request's session cookie. A cookie that signed out opens no more, however
// long it would still be valid.
func (s *Server) session(r *http.Request) (*session, bool) {
	if r == nil {
		return nil, false
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil || s.ended.has(c.Value, s.now()) {
		return nil, false
	}
	var sess session
	if s.auth.seal.open(sessionCookie, c.Value, &sess) != nil || sess.Role == "" {
		return nil, false
	}
	return &sess, true
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	// The cookie stays valid until it expires, so the console bars it for that long.
	if c, err := r.Cookie(sessionCookie); err == nil {
		if _, ok := s.session(r); ok {
			s.ended.end(c.Value, s.now().Add(userSessionTTL), s.now())
		}
	}
	clearCookie(w, sessionCookie)
	// The request still carries the session that this answer ends.
	s.message(w, nil, http.StatusOK, "Signed out", "You are signed out of the console. Your session at the identity provider stays.")
}

// signedIn serves page only with a valid session; otherwise it starts the sign-in and returns here.
func (s *Server) signedIn(page func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.session(r)
		if !ok {
			http.Redirect(w, r, "/auth/login?return="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
			return
		}
		page(w, r, sess)
	}
}

// adminOnly serves the page to admins and answers everybody else with 403.
func (s *Server) adminOnly(page func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return s.signedIn(func(w http.ResponseWriter, r *http.Request, sess *session) {
		if sess.Role != roleAdmin {
			s.message(w, r, http.StatusForbidden, "Admins only", adminsOnly)
			return
		}
		page(w, r, sess)
	})
}
