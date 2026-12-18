// Package console serves the web console: OIDC sign-in, roles from the groups claim, an overview of
// tailnets, spokes, ingresses and sites read from the Kubernetes API, the signed-in person's access
// from the live policy the operator's console API returns, and, when switched on, TailnetGrants
// managed by admins behind a hash-chained audit log, with access requests that admins approve.
package console

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"errors"
	"html/template"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

//go:embed assets
var assets embed.FS

// The only script is the embedded page module; it may fetch the console's own pages.
const contentSecurityPolicy = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; " +
	"form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// pollInterval is how often the page module fetches a live page again.
const pollInterval = 10 * time.Second

// Server is the console's HTTP surface.
type Server struct {
	auth   *authenticator
	reader client.Reader
	dir    *directory
	log    logr.Logger
	pages  map[string]*template.Template
	poll   time.Duration
	// writer and audit are set only with access management.
	writer    client.Client
	audit     *auditLog
	now       func() time.Time
	fourEyes  bool
	retention int // days before the console deletes what is done; 0 deletes nothing
	// limitOpen and limitRate bound a user's requests, limitOpenTotal and limitRateTotal the
	// requests of everybody who asks as a user; 0 switches a limit off.
	limitOpen, limitRate               int
	limitOpenTotal, limitRateTotal     int
	refusedOpen, refusedRate           atomic.Int64  // requests refused at each limit of one person
	refusedOpenTotal, refusedRateTotal atomic.Int64  // requests refused at each limit over everybody
	ended                              endedSessions // cookies of persons who signed out
	decisions                          sync.Mutex    // one request or request decision at a time; taken before changes
	changes                            sync.Mutex    // an audit entry and its change, or one observation run
	breaks                             atomic.Int64  // audit chain breaks found by the last check
}

type page struct {
	Title   string
	Session *session
	Admin   bool // the session is a console admin, with or without access management
	Manage  bool // the grant and audit links: access management is on and the session is an admin
	// Requests links the request page with access management; Pending counts the undecided
	// requests for an admin.
	Requests bool
	Pending  int
	PollMS   int64 // how often the page module fetches a live page again; 0 disables it
	Body     any
}

// message is the body of a message page. SignedIn chooses the way on: the overview for a person
// with a session, the sign-in for anybody else.
type message struct {
	Heading, Text string
	SignedIn      bool
}

// New creates the server with a fresh session key: a restart signs everybody out.
// writer creates and patches TailnetGrants and the audit anchor; it is used only when
// cfg.AuditDir is set.
func New(cfg Config, reader client.Reader, writer client.Client, log logr.Logger) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.AuditDir != "" && writer == nil {
		return nil, errors.New("console access management needs a writing client")
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	seal, err := newSealer(key, time.Now)
	if err != nil {
		return nil, err
	}
	pages := map[string]*template.Template{}
	for _, name := range []string{"overview", "access", "access_people", "policy", "message", "grants", "grant_new", "grant_confirm", "audit", "requests", "spoke", "gateway"} {
		files := []string{"assets/layout.html", "assets/" + name + ".html"}
		if name == "requests" || name == "grants" {
			files = append(files, "assets/grant_records.html")
		}
		if name == "overview" {
			files = append(files, "assets/map.html")
		}
		t, err := template.New(name).Funcs(template.FuncMap{"add": func(a, b int) int { return a + b }}).ParseFS(assets, files...)
		if err != nil {
			return nil, err
		}
		pages[name] = t
	}
	dir := newDirectory(cfg.OperatorURL, cfg.TokenFile)
	dir.caFile = cfg.OperatorCAFile
	s := &Server{
		auth:   &authenticator{cfg: cfg, seal: seal, now: time.Now, client: &http.Client{Timeout: 10 * time.Second}},
		reader: reader, dir: dir, log: log, pages: pages, poll: pollInterval, now: time.Now,
	}
	if cfg.AuditDir != "" {
		s.writer, s.fourEyes, s.retention = writer, cfg.FourEyes, cfg.RetentionDays
		s.limitOpen, s.limitRate = cfg.RequestLimitOpen, cfg.RequestLimitRate
		s.limitOpenTotal, s.limitRateTotal = cfg.RequestLimitOpenTotal, cfg.RequestLimitRateTotal
		s.audit = newAuditLog(cfg.AuditDir, configMapAnchor{c: writer, namespace: cfg.Namespace, name: cfg.AuditAnchor}, log.WithName("audit"), time.Now)
	}
	return s, nil
}

// Handler returns the routes behind the security headers and cross-origin protection.
func (s *Server) Handler() http.Handler {
	static, _ := fs.Sub(assets, "assets/static")
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /healthz", ok)
	mux.HandleFunc("GET /readyz", ok)
	mux.HandleFunc("GET /auth/login", s.login)
	mux.HandleFunc("GET /auth/callback", s.callback)
	mux.HandleFunc("POST /auth/logout", s.logout)
	mux.HandleFunc("GET /{$}", s.signedIn(s.overviewPage))
	mux.HandleFunc("GET /access", s.signedIn(s.accessPage))
	mux.HandleFunc("GET /access/people", s.adminOnly(s.peoplePage))
	mux.HandleFunc("GET /policy", s.adminOnly(s.policyPage))
	if s.audit != nil {
		mux.HandleFunc("GET /grants", s.adminOnly(s.grantsPage))
		mux.HandleFunc("GET /grants/new", s.adminOnly(s.grantNewPage))
		mux.HandleFunc("POST /grants", s.adminOnly(s.grantCreate))
		mux.HandleFunc("POST /grants/{name}/extend", s.adminOnly(s.setExpiry(false)))
		mux.HandleFunc("POST /grants/{name}/revoke", s.signedIn(s.setExpiry(true)))
		mux.HandleFunc("GET /audit", s.adminOnly(s.auditPage))
		mux.HandleFunc("GET /requests", s.signedIn(s.requestsPage))
		mux.HandleFunc("GET /requests/new", s.signedIn(s.requestNewPage))
		mux.HandleFunc("POST /requests", s.signedIn(s.requestCreate))
		mux.HandleFunc("POST /grants/{name}/request", s.signedIn(s.requestExtend))
		mux.HandleFunc("POST /requests/{name}/approve", s.adminOnly(s.decide("approve")))
		mux.HandleFunc("POST /requests/{name}/reject", s.adminOnly(s.decide("reject")))
		mux.HandleFunc("POST /requests/{name}/withdraw", s.signedIn(s.decide("withdraw")))
		mux.HandleFunc("GET /spokes/{tailnet}/{spoke}", s.adminOnly(s.spokePage))
		mux.HandleFunc("POST /spokes/{tailnet}/{spoke}/approve", s.adminOnly(s.spokeApprove))
		mux.HandleFunc("POST /spokes/{tailnet}/{spoke}/access/approve", s.adminOnly(s.spokeAccessApprove))
		mux.HandleFunc("POST /spokes/{tailnet}/{spoke}/access/withdraw", s.adminOnly(s.spokeAccessWithdraw))
		mux.HandleFunc("GET /gateways/{tailnet}/{name}", s.adminOnly(s.gatewayPage))
		mux.HandleFunc("POST /gateways/{tailnet}/{name}/restart", s.adminOnly(s.gatewayRestart))
	}
	return headers(http.NewCrossOriginProtection().Handler(mux))
}

func ok(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok\n"))
}

func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// render buffers the page so a template error never sends half a page.
func (s *Server) render(w http.ResponseWriter, status int, name string, p page) {
	p.Requests = s.audit != nil && p.Session != nil
	p.Admin = p.Session != nil && p.Session.Role == roleAdmin
	p.Manage = p.Requests && p.Admin
	p.PollMS = s.poll.Milliseconds()
	if p.Manage {
		// ponytail: one request list per admin page view; read the count from an informer if
		// admins or requests become many.
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		counts, err := s.pending(ctx)
		cancel()
		if err != nil {
			s.log.Info("request count failed")
		}
		for _, n := range counts {
			p.Pending += n
		}
	}
	var buf bytes.Buffer
	if err := s.pages[name].ExecuteTemplate(&buf, "layout", p); err != nil {
		s.log.Error(err, "render page", "page", name)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

// message pages show no session: they also answer sign-in failures and the sign-out.
// message answers with a heading and a text. r is nil when the answer ends the session.
func (s *Server) message(w http.ResponseWriter, r *http.Request, status int, heading, text string) {
	_, in := s.session(r)
	s.render(w, status, "message", page{Title: heading, Body: message{Heading: heading, Text: text, SignedIn: in}})
}
