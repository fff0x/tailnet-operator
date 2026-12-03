package console

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/broker"
)

// apiCondition, gatewayRow, fragmentDiff and fragmentState mirror the answers of the operator's
// console API; the console decodes only what it shows.
type apiCondition struct {
	Status  string `json:"status"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

func (c apiCondition) state() state {
	switch {
	case c.Reason == "":
		return state{Text: "—", Class: "unknown"}
	case c.Status == "True":
		return state{Text: c.Reason, Class: "ok"}
	case c.Status == "False":
		return state{Text: c.Reason, Class: "bad"}
	}
	return state{Text: c.Reason, Class: "unknown"}
}

type gatewayRow struct {
	Cluster     string       `json:"cluster"`
	Name        string       `json:"name"`
	Hostname    string       `json:"hostname"`
	Ready       apiCondition `json:"ready"`
	Workload    apiCondition `json:"workload"`
	PodUID      string       `json:"podUID"`
	Restartable bool         `json:"restartable"`
}

type fragmentDiff struct {
	TagsAdded     []string `json:"tagsAdded"`
	TagsRemoved   []string `json:"tagsRemoved"`
	RoutesAdded   []string `json:"routesAdded"`
	RoutesRemoved []string `json:"routesRemoved"`
	// Node IDs of the spoke's routers, where the hub binds route approval to nodes.
	RoutersAdded   []string `json:"routersAdded"`
	RoutersRemoved []string `json:"routersRemoved"`
	GrantsAdded    []string `json:"grantsAdded"`
	GrantsRemoved  []string `json:"grantsRemoved"`
}

func (d fragmentDiff) added() int {
	return len(d.TagsAdded) + len(d.RoutesAdded) + len(d.RoutersAdded) + len(d.GrantsAdded)
}

func (d fragmentDiff) removed() int {
	return len(d.TagsRemoved) + len(d.RoutesRemoved) + len(d.RoutersRemoved) + len(d.GrantsRemoved)
}

// groups shows the diff by kind; a kind the fragment does not touch is left out.
func (d fragmentDiff) groups() []diffGroup {
	var out []diffGroup
	for _, g := range []diffGroup{
		{Kind: "Tags", Added: d.TagsAdded, Removed: d.TagsRemoved},
		{Kind: "Routes", Added: d.RoutesAdded, Removed: d.RoutesRemoved},
		{Kind: "Router nodes", Added: d.RoutersAdded, Removed: d.RoutersRemoved},
		{Kind: "Grants", Added: d.GrantsAdded, Removed: d.GrantsRemoved},
	} {
		if len(g.Added)+len(g.Removed) > 0 {
			out = append(out, g)
		}
	}
	return out
}

type diffGroup struct {
	Kind    string
	Added   []string
	Removed []string
}

type fragmentState struct {
	Spoke        string       `json:"spoke"`
	Approval     string       `json:"approval"`
	FetchedHash  string       `json:"fetchedHash"`
	ApprovedHash string       `json:"approvedHash"`
	PendingHash  string       `json:"pendingHash"`
	Diff         fragmentDiff `json:"diff"`
}

// gatewayView is one gateway as a page shows it.
type gatewayView struct {
	Tailnet  string
	Cluster  string // empty: a gateway of this cluster
	Where    string
	Name     string
	Hostname string
	Ready    state
	Workload state
	Message  string
	Stale    bool
	PodUID   string
	Link     string // the gateway's page; empty without access management
	Restart  string // the same page where it offers the restart; empty when this admin cannot restart it
}

func gatewayLink(tailnet, cluster, name string) string {
	link := "/gateways/" + url.PathEscape(tailnet) + "/" + url.PathEscape(name)
	if cluster != "" {
		link += "?cluster=" + url.QueryEscape(cluster)
	}
	return link
}

// hubCluster is how an audit entry names the cluster of the hub's own gateways.
const hubCluster = "this cluster"

// spokeKey and gatewayKey name what an audit entry is about; the audit page groups, filters and
// links by them. A gateway belongs to one cluster: the hub's is tailnet/name, a spoke's
// tailnet/name@cluster, so two clusters may use the same gateway name.
func spokeKey(tailnet, spoke string) string { return tailnet + "/" + spoke }

func gatewayKey(tailnet, cluster, name string) string {
	if cluster == "" || cluster == hubCluster {
		return tailnet + "/" + name
	}
	return tailnet + "/" + name + "@" + cluster
}

// auditLink is the audit log narrowed to one grant, spoke or gateway.
func auditLink(kind, key string) string {
	return "/audit?" + url.Values{kind: {key}}.Encode()
}

// about reports whether entry i belongs to what match selects. A failed release or restart
// written before v0.29.1 names nothing; it follows its attempt directly, because both are written
// with s.changes held.
func about(entries []auditEntry, i int, match func(auditRow) bool) bool {
	e := entries[i]
	if match(auditRowOf(e)) {
		return true
	}
	return e.Action == actionFailed && i > 0 && e.Details["action"] == entries[i-1].Action && match(auditRowOf(entries[i-1]))
}

// history is what the audit log holds about one spoke or gateway, newest first.
func (s *Server) history(ctx context.Context, match func(auditRow) bool) []auditRow {
	st := s.audit.state(ctx)
	if st.Err != nil {
		s.log.Error(st.Err, "audit check failed")
		return nil
	}
	var rows []auditRow
	for i := len(st.Entries) - 1; i >= 0 && len(rows) < auditPage; i-- {
		if about(st.Entries, i, match) {
			rows = append(rows, auditRowOf(st.Entries[i]))
		}
	}
	return rows
}

// gatewayViews lists the Tailnet's gateways here and in its spokes. manage adds the link to each
// gateway's page, and the restart for the gateways the operator reports restartable.
func (s *Server) gatewayViews(ctx context.Context, tailnet string, manage bool) ([]gatewayView, error) {
	rows, err := s.dir.gateways(ctx, tailnet)
	if err != nil {
		return nil, err
	}
	out := make([]gatewayView, 0, len(rows))
	for _, g := range rows {
		v := gatewayView{Tailnet: tailnet, Cluster: g.Cluster, Where: "this cluster", Name: g.Name, Hostname: g.Hostname,
			Ready: g.Ready.state(), Workload: g.Workload.state(), Message: g.Workload.Message,
			Stale: g.Workload.Reason == "PodTemplateStale", PodUID: g.PodUID}
		if g.Cluster != "" {
			v.Where = "spoke " + g.Cluster
		}
		if manage {
			v.Link = gatewayLink(tailnet, g.Cluster, g.Name)
		}
		if manage && g.Restartable {
			v.Restart = v.Link
		}
		out = append(out, v)
	}
	return out, nil
}

// gatewayOf finds the gateway a page names. The list may be up to directoryTTL old, so a Pod that
// somebody restarted with kubectl a moment ago can still be offered; the operator then refuses
// the UID.
func (s *Server) gatewayOf(w http.ResponseWriter, r *http.Request) *gatewayView {
	tailnet, name := r.PathValue("tailnet"), r.PathValue("name")
	views, err := s.gatewayViews(r.Context(), tailnet, true)
	if err != nil {
		s.log.Info("gateway read failed", "tailnet", tailnet)
		s.message(w, r, http.StatusServiceUnavailable, "Gateways unavailable", "The console cannot read the gateways right now.")
		return nil
	}
	i := slices.IndexFunc(views, func(v gatewayView) bool { return v.Name == name && v.Cluster == r.URL.Query().Get("cluster") })
	if i < 0 {
		s.message(w, r, http.StatusNotFound, "No such gateway", "The gateway is not one of this Tailnet's.")
		return nil
	}
	return &views[i]
}

// gatewayBody is one gateway with what the log knows about it.
type gatewayBody struct {
	*gatewayView
	History []auditRow
	Audit   string // the audit log narrowed to this gateway
}

// gatewayPage shows the gateway and its history. While its Pod is stale, it also asks for the
// restart once more and names what that interrupts.
func (s *Server) gatewayPage(w http.ResponseWriter, r *http.Request, sess *session) {
	g := s.gatewayOf(w, r)
	if g == nil {
		return
	}
	key := gatewayKey(g.Tailnet, g.Cluster, g.Name)
	body := gatewayBody{gatewayView: g, Audit: auditLink("gateway", key),
		History: s.history(r.Context(), func(row auditRow) bool { return row.Gateway == key })}
	s.render(w, http.StatusOK, "gateway", page{Title: "Gateway " + g.Name, Session: sess, Body: body})
}

// gatewayRestart has the operator delete the gateway's Pod. The StatefulSet (OnDelete) creates it
// again from the template the spec asks for.
func (s *Server) gatewayRestart(w http.ResponseWriter, r *http.Request, sess *session) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if r.ParseForm() != nil {
		s.message(w, r, http.StatusBadRequest, "Invalid form", "The form could not be read.")
		return
	}
	g := s.gatewayOf(w, r)
	if g == nil {
		return
	}
	if g.Restart == "" {
		s.message(w, r, http.StatusConflict, "Nothing to restart",
			"The gateway's Pod already runs what the spec asks for, or this cluster does not let the hub restart it.")
		return
	}
	if uid := r.PostForm.Get("podUID"); uid != g.PodUID {
		s.message(w, r, http.StatusConflict, "Changed meanwhile",
			"The gateway's Pod is no longer the one the page showed. Reload the page and try again.")
		return
	}
	e := auditEntry{Action: "gateway.restart", Actor: actorOf(sess), Tailnet: g.Tailnet,
		Details: map[string]any{"gateway": g.Name, "cluster": or(g.Cluster, hubCluster), "podUID": g.PodUID, "reason": g.Message}}
	path := "gateways/" + url.PathEscape(g.Name) + "/restart"
	body := map[string]string{"cluster": g.Cluster, "podUID": g.PodUID}
	if s.change(w, r, e, func() error { return s.dir.post(r.Context(), g.Tailnet, path, body) }) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
	}
}

// spokeAccess is what the hub holds about the key a spoke asks it for tokens with. A spoke with
// spec.hub holds no Headscale API key; the hub carries out its calls once an admin approved the
// key. The fields hold fingerprints, except Key.
type spokeAccess struct {
	Published string // the key the spoke publishes now; empty for a spoke without spec.hub
	Approved  string // the key the admins approved
	Waiting   string // the published key, while the spoke asked with it and it is not approved
	Since     string
	Key       string // the waiting key itself; the approve form carries it
	First     bool   // one admin approved the waiting key, a second must
	Current   bool   // the approved key is the published one: the hub issues tokens
}

func spokeAccessOf(tn *tnv1.Tailnet, spoke string) spokeAccess {
	var published string
	for _, st := range tn.Status.Spokes {
		if st.Name == spoke {
			published = st.HubKey
		}
	}
	k := broker.ParseState(tn.Annotations[broker.Annotation])[spoke]
	a := spokeAccess{Published: broker.KeyID(published), Approved: broker.KeyID(k.Approved),
		Current: published != "" && k.Approved == published}
	// A request with a key the spoke no longer publishes is moot: the hub issues a token only
	// for the published key.
	if published != "" && k.Requested == published && !a.Current {
		a.Waiting, a.Key, a.First = a.Published, published, k.First == published
		if k.RequestedAt != nil {
			a.Since = k.RequestedAt.UTC().Format("2006-01-02 15:04 UTC")
		}
	}
	return a
}

const (
	actionAccessApprove  = "spoke.access.approve"
	actionAccessWithdraw = "spoke.access.withdraw"
)

// firstApprover is the admin who gave the first of two approvals for this key of the spoke, as
// a provider identifier; empty when the log holds none that still stands. A withdrawal, an
// approval that took effect and an approval of another key each end a first approval, and so
// does the failure that follows an attempt.
func firstApprover(entries []auditEntry, tailnet, spoke, fingerprint string) string {
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if e.Tailnet != tailnet || e.Details["spoke"] != spoke {
			continue
		}
		switch e.Action {
		case actionFailed:
			if a := e.Details["action"]; a == actionAccessApprove || a == actionAccessWithdraw {
				i-- // the attempt directly before it changed nothing
			}
		case actionAccessWithdraw:
			return ""
		case actionAccessApprove:
			if e.Details["step"] != "first" || e.Details["key"] != fingerprint || e.Actor == nil {
				return ""
			}
			return providerID(e.Actor.Issuer, e.Actor.Subject)
		}
	}
	return ""
}

// spokeTailnet reads the Tailnet a spoke page names and answers the request itself when it
// cannot.
func (s *Server) spokeTailnet(w http.ResponseWriter, r *http.Request) *tnv1.Tailnet {
	var tn tnv1.Tailnet
	if err := s.reader.Get(r.Context(), client.ObjectKey{Name: r.PathValue("tailnet")}, &tn); err != nil {
		if apierrors.IsNotFound(err) {
			s.message(w, r, http.StatusNotFound, "No such spoke", "The Tailnet has no spoke of that name.")
			return nil
		}
		s.log.Info("tailnet read failed", "tailnet", r.PathValue("tailnet"))
		s.message(w, r, http.StatusServiceUnavailable, "Spoke unavailable", "The console cannot read the cluster state right now.")
		return nil
	}
	return &tn
}

// spokeAccessApprove approves the key a spoke asks with. The approval is for the key the page
// showed: a spoke that publishes another key meanwhile waits again. With four-eyes approval the
// first admin is recorded and a second, different admin makes the approval take effect.
func (s *Server) spokeAccessApprove(w http.ResponseWriter, r *http.Request, sess *session) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if r.ParseForm() != nil {
		s.message(w, r, http.StatusBadRequest, "Invalid form", "The form could not be read.")
		return
	}
	tn := s.spokeTailnet(w, r)
	if tn == nil {
		return
	}
	spoke := r.PathValue("spoke")
	acc := spokeAccessOf(tn, spoke)
	if acc.Key == "" || r.PostForm.Get("key") != acc.Key {
		s.message(w, r, http.StatusConflict, "Changed meanwhile",
			"The spoke asks with another key than the page showed, or nothing waits for an approval. Reload the page.")
		return
	}
	step := "final"
	if s.fourEyes {
		st := s.audit.state(r.Context())
		if st.Err != nil {
			s.log.Error(st.Err, "audit check failed")
			s.message(w, r, http.StatusServiceUnavailable, "Change refused", "The console cannot read its audit log, so it cannot tell who approved first.")
			return
		}
		first := ""
		if acc.First {
			first = firstApprover(st.Entries, tn.Name, spoke, acc.Waiting)
		}
		switch first {
		case "":
			step = "first"
		case providerID(sess.Issuer, sess.Subject):
			s.message(w, r, http.StatusConflict, "Second admin needed", "You gave the first approval. Another admin must give the second.")
			return
		}
	}
	e := auditEntry{Action: actionAccessApprove, Actor: actorOf(sess), Tailnet: tn.Name,
		Details: map[string]any{"spoke": spoke, "key": acc.Waiting, "step": step}}
	path := "spokes/" + url.PathEscape(spoke) + "/key"
	if s.change(w, r, e, func() error {
		return s.dir.post(r.Context(), tn.Name, path, map[string]string{"key": acc.Key, "step": step})
	}) {
		http.Redirect(w, r, spokeLink(tn.Name, spoke), http.StatusSeeOther)
	}
}

// spokeAccessWithdraw takes the approval back. The hub checks it on every call of the spoke, so
// the spoke's token is refused from the next call on.
func (s *Server) spokeAccessWithdraw(w http.ResponseWriter, r *http.Request, sess *session) {
	tn := s.spokeTailnet(w, r)
	if tn == nil {
		return
	}
	spoke := r.PathValue("spoke")
	acc := spokeAccessOf(tn, spoke)
	if acc.Approved == "" && !acc.First {
		s.message(w, r, http.StatusConflict, "Nothing to withdraw", "The spoke has no approval. Reload the page.")
		return
	}
	e := auditEntry{Action: actionAccessWithdraw, Actor: actorOf(sess), Tailnet: tn.Name,
		Details: map[string]any{"spoke": spoke, "key": or(acc.Approved, acc.Waiting)}}
	path := "spokes/" + url.PathEscape(spoke) + "/key"
	if s.change(w, r, e, func() error { return s.dir.remove(r.Context(), tn.Name, path) }) {
		http.Redirect(w, r, spokeLink(tn.Name, spoke), http.StatusSeeOther)
	}
}

// spokeBody is one spoke's fragment state with its diff and what the log knows about it.
type spokeBody struct {
	Tailnet, Spoke string
	Access         spokeAccess
	FourEyes       bool
	Approval       string
	Fetched        string
	Approved       string
	Pending        string
	Added, Removed int
	Diff           []diffGroup
	History        []auditRow
	Audit          string // the audit log narrowed to this spoke
}

func (s *Server) spokePage(w http.ResponseWriter, r *http.Request, sess *session) {
	tailnet, spoke := r.PathValue("tailnet"), r.PathValue("spoke")
	st, err := s.dir.fragment(r.Context(), tailnet, spoke)
	if err != nil {
		if apiStatus(err) == http.StatusNotFound {
			s.message(w, r, http.StatusNotFound, "No such spoke", "The Tailnet has no spoke of that name.")
			return
		}
		s.log.Info("spoke read failed", "tailnet", tailnet)
		s.message(w, r, http.StatusServiceUnavailable, "Spoke unavailable", "The console cannot read the spoke's fragment right now.")
		return
	}
	tn := s.spokeTailnet(w, r)
	if tn == nil {
		return
	}
	// The history holds the releases made in the console and every change the console observed, a
	// release with kubectl among them.
	key := spokeKey(tailnet, spoke)
	body := spokeBody{Tailnet: tailnet, Spoke: spoke, Access: spokeAccessOf(tn, spoke), FourEyes: s.fourEyes,
		Approval: st.Approval, Fetched: st.FetchedHash,
		Approved: st.ApprovedHash, Pending: st.PendingHash, Added: st.Diff.added(), Removed: st.Diff.removed(),
		Diff: st.Diff.groups(), Audit: auditLink("spoke", key),
		History: s.history(r.Context(), func(row auditRow) bool { return row.Spoke == key })}
	s.render(w, http.StatusOK, "spoke", page{Title: "Spoke " + spoke, Session: sess, Body: body})
}

// spokeApprove releases the fragment the hub holds. The operator adopts it only while the hash is
// the one it fetched, so a page left open releases nothing.
func (s *Server) spokeApprove(w http.ResponseWriter, r *http.Request, sess *session) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if r.ParseForm() != nil {
		s.message(w, r, http.StatusBadRequest, "Invalid form", "The form could not be read.")
		return
	}
	tailnet, spoke := r.PathValue("tailnet"), r.PathValue("spoke")
	st, err := s.dir.fragment(r.Context(), tailnet, spoke)
	if err != nil {
		s.message(w, r, http.StatusServiceUnavailable, "Spoke unavailable", "The console cannot read the spoke's fragment right now.")
		return
	}
	if st.PendingHash == "" || r.PostForm.Get("hash") != st.PendingHash {
		s.message(w, r, http.StatusConflict, "Changed meanwhile",
			"The spoke exports something else than the page showed, or there is nothing to release. Reload the page.")
		return
	}
	e := auditEntry{Action: "spoke.approve", Actor: actorOf(sess), Tailnet: tailnet, Details: diffDetails(st)}
	path := "spokes/" + url.PathEscape(spoke) + "/approve"
	if s.change(w, r, e, func() error { return s.dir.post(r.Context(), tailnet, path, map[string]string{"hash": st.PendingHash}) }) {
		// Return to the overview, as the gateway restart does. The hub adopts the fragment on its
		// next reconcile, so the spoke page would still render the pending diff for a moment and
		// look as if the release did nothing.
		http.Redirect(w, r, "/", http.StatusSeeOther)
	}
}

// maxDiffDetails bounds what one release writes to the log. The audit scanner reads at most 1 MiB
// per line, and a fragment may carry thousands of entries.
const maxDiffDetails = 32 << 10

// diffDetails records the hash and the entries the release adopts; past the limit it keeps the
// counts only, so the entry stays readable.
func diffDetails(st fragmentState) map[string]any {
	d := map[string]any{"spoke": st.Spoke, "hash": st.PendingHash, "from": or(st.ApprovedHash, "none"),
		"added": st.Diff.added(), "removed": st.Diff.removed()}
	if b, err := json.Marshal(st.Diff); err == nil && len(b) <= maxDiffDetails {
		d["diff"] = st.Diff
	} else {
		d["diff"] = "too large for the log"
	}
	return d
}

// spokeObservation is what the log knows of one spoke's fragment.
type spokeObservation struct {
	Fetched  string `json:"fetchedHash"`
	Approved string `json:"approvedHash"`
	Pending  string `json:"pendingHash"`
}

// knownSpokes replays the log: the last observed state of every spoke, by tailnet and name.
func knownSpokes(entries []auditEntry) map[string]spokeObservation {
	known := map[string]spokeObservation{}
	for _, e := range entries {
		spoke, ok := e.Details["spoke"].(string)
		if e.Action != actionSpokeObserved || !ok {
			continue
		}
		key := e.Tailnet + "/" + spoke
		if e.Details["change"] == "removed" {
			delete(known, key)
			continue
		}
		var obs spokeObservation
		b, _ := json.Marshal(e.Details)
		_ = json.Unmarshal(b, &obs)
		known[key] = obs
	}
	return known
}

// spokeChange names what the hub reports that the log does not know yet.
func spokeChange(old spokeObservation, had bool, cur spokeObservation) string {
	switch {
	case !had:
		return "seen"
	case old.Approved != cur.Approved:
		return "approved"
	case old != cur:
		return "fetched"
	}
	return ""
}

func spokeDetails(spoke, change string, obs spokeObservation) map[string]any {
	return map[string]any{"spoke": spoke, "change": change, "fetchedHash": obs.Fetched,
		"approvedHash": obs.Approved, "pendingHash": obs.Pending}
}

// spokeLink is the spoke's page; only admins with access management follow it.
func spokeLink(tailnet, spoke string) string {
	return "/spokes/" + url.PathEscape(tailnet) + "/" + url.PathEscape(spoke)
}
