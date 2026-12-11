package console

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
)

// state is one condition as the page shows it: the reason, coloured by status.
type state struct {
	Text  string
	Class string // ok, bad, unknown, or neutral for a chosen policy mode
}

func condState(conds []metav1.Condition, t string) state {
	c := meta.FindStatusCondition(conds, t)
	switch {
	case c == nil:
		return state{Text: "—", Class: "unknown"}
	case c.Status == metav1.ConditionTrue:
		return state{Text: c.Reason, Class: "ok"}
	case c.Status == metav1.ConditionFalse:
		return state{Text: c.Reason, Class: "bad"}
	}
	return state{Text: c.Reason, Class: "unknown"}
}

// policyState shows PolicyApplied. A False that only names the chosen mode (DryRun,
// PolicyModeFile, Export) is neutral; every other False (HubPending, NoAPIKey, errors) is a fault.
func policyState(conds []metav1.Condition) state {
	st := condState(conds, "PolicyApplied")
	if st.Class == "bad" && slices.Contains([]string{"DryRun", "PolicyModeFile", "Export"}, st.Text) {
		st.Class = "neutral"
	}
	return st
}

type tailnetRow struct {
	Name, Server, Version, Mode, Generated string
	Policy                                 state
}

type spokeRow struct {
	Tailnet, Name              string
	Reachable, Valid, Approved state
	Pending                    bool
	Added, Removed             int    // what the waiting fragment would change
	Link                       string // the spoke's page; only admins with access management get one
	Access                     spokeAccess
}

type ingressRow struct {
	Namespace, Name, Tailnet, Tag string
	Hosts, Ports, AllowFrom       []string
	Broad                         bool // BroadSource=True: a source names everyone or a class of nodes
	Ready, Nodes                  state
}

type siteRow struct {
	Tailnet, Name, Owner, Description string
	Prefixes                          []string
	Ready                             state
}

type overview struct {
	Maps      []tailnetMap
	Tailnets  []tailnetRow
	Spokes    []spokeRow
	Gateways  []gatewayView
	Ingresses []ingressRow
	Sites     []siteRow
	Needs     needsAttention
	Counts    overviewCounts
}

type overviewCounts struct {
	Map, Tailnets, Spokes, Gateways, Ingresses, Sites, Tags sectionCount
}

type sectionCount struct {
	Total, Negative, Unknown int
	Incomplete               bool // API data for this section could not be read
}

// A negative condition or an offline node takes precedence over an unknown signal.
// A chosen policy mode is neither a failure nor missing information.
func (c *sectionCount) add(states ...state) {
	c.Total++
	unknown := false
	for _, st := range states {
		switch st.Class {
		case "bad":
			c.Negative++
			return
		case "unknown":
			unknown = true
		}
	}
	if unknown {
		c.Unknown++
	}
}

// needsAttention is what the overview repeats at the top: a gateway whose Pod does not run what
// its spec asks for, a spoke fragment waiting for a release, and a spoke whose key waits for the
// approval that lets it use the control server through this hub.
type needsAttention struct {
	Gateways []gatewayView
	Spokes   []spokeRow
	Access   []spokeRow
}

func (n needsAttention) Count() int { return len(n.Gateways) + len(n.Spokes) + len(n.Access) }

func policyMode(tn *tnv1.Tailnet) string {
	switch {
	case tn.Spec.Policy.Mode == "Export":
		return "Export"
	case tn.Spec.Policy.BaseConfigMap == "":
		return "off"
	case tn.Spec.Policy.Mode == "":
		return "DryRun"
	}
	return tn.Spec.Policy.Mode
}

// maskUsers keeps groups, tags and autogroups and replaces user references by their count:
// a user reference names a person, and the overview is visible to every signed-in user.
func maskUsers(sources []string) []string {
	var out []string
	users := 0
	for _, s := range sources {
		if strings.Contains(s, "@") {
			users++
			continue
		}
		out = append(out, s)
	}
	if users > 0 {
		out = append(out, fmt.Sprintf("%d user(s)", users))
	}
	return out
}

// loadOverview reads what the page shows. manage is true for an admin with access management:
// only they get the links that lead to a change.
func (s *Server) loadOverview(ctx context.Context, manage bool) (overview, error) {
	var tns tnv1.TailnetList
	var ins tnv1.TailnetIngressList
	var sites tnv1.TailnetSiteList
	if err := s.reader.List(ctx, &tns); err != nil {
		return overview{}, err
	}
	if err := s.reader.List(ctx, &ins); err != nil {
		return overview{}, err
	}
	if err := s.reader.List(ctx, &sites); err != nil {
		return overview{}, err
	}
	var o overview
	for i := range tns.Items {
		tn := &tns.Items[i]
		row := tailnetRow{Name: tn.Name, Server: tn.Spec.Server, Version: tn.Status.Version, Mode: policyMode(tn),
			Policy: policyState(tn.Status.Conditions)}
		if p := tn.Status.Policy; p != nil {
			row.Generated = fmt.Sprintf("%d tags, %d grants, %d routes", p.Generated.Tags, p.Generated.Grants, p.Generated.Routes)
		}
		o.Tailnets = append(o.Tailnets, row)
		o.Counts.Tailnets.add(row.Policy)
		o.Counts.Map.add(row.Policy)
		// The map draws configured spokes, even before their first status arrives.
		mapped := make(map[string]bool, len(tn.Spec.Policy.Spokes))
		for _, ref := range tn.Spec.Policy.Spokes {
			mapped[ref.Name] = true
		}
		for _, sp := range tn.Status.Spokes {
			spoke := spokeRow{Tailnet: tn.Name, Name: sp.Name,
				Reachable: condState(sp.Conditions, "SpokeReachable"), Valid: condState(sp.Conditions, "SpokeFragmentValid"),
				Approved: condState(sp.Conditions, "SpokeFragmentApproved"), Pending: sp.PendingHash != "",
				Access: spokeAccessOf(tn, sp.Name)}
			if d := sp.PendingDelta; d != nil {
				spoke.Added = d.TagsAdded + d.GrantsAdded + d.RoutesAdded + d.RoutersAdded
				spoke.Removed = d.TagsRemoved + d.GrantsRemoved + d.RoutesRemoved + d.RoutersRemoved
			}
			if manage {
				spoke.Link = spokeLink(tn.Name, sp.Name)
			}
			o.Spokes = append(o.Spokes, spoke)
			o.Counts.Spokes.add(spoke.Reachable, spoke.Valid, spoke.Approved)
			if mapped[sp.Name] {
				o.Counts.Map.add(spoke.Reachable, spoke.Valid, spoke.Approved)
				delete(mapped, sp.Name)
			}
		}
		for range mapped {
			o.Counts.Map.add(state{Class: "unknown"})
		}
		gws, err := s.gatewayViews(ctx, tn.Name, manage)
		if err != nil {
			s.log.Info("gateway read failed", "tailnet", tn.Name)
			o.Counts.Gateways.Incomplete = true
		}
		o.Gateways = append(o.Gateways, gws...)
	}
	for i := range ins.Items {
		in := &ins.Items[i]
		o.Ingresses = append(o.Ingresses, ingressRow{Namespace: in.Namespace, Name: in.Name, Tailnet: in.Spec.TailnetRef.Name,
			Tag: in.Status.Tag, Hosts: in.Status.Hosts, Ports: exposePorts(in), AllowFrom: maskUsers(in.Spec.AllowFrom),
			Broad: meta.IsStatusConditionTrue(in.Status.Conditions, "BroadSource"),
			Ready: condState(in.Status.Conditions, "Ready")})
	}
	for i := range sites.Items {
		st := &sites.Items[i]
		row := siteRow{Tailnet: st.Spec.TailnetRef.Name, Name: st.Name, Owner: st.Spec.Owner, Description: st.Spec.Description,
			Ready: condState(st.Status.Conditions, "Ready")}
		for _, p := range st.Spec.Prefixes {
			row.Prefixes = append(row.Prefixes, string(p))
		}
		o.Sites = append(o.Sites, row)
	}
	dataByTailnet := map[string]tailnetData{}
	for i := range tns.Items {
		tn := &tns.Items[i]
		var tIns []tnv1.TailnetIngress
		var tSites []tnv1.TailnetSite
		for _, in := range ins.Items {
			if in.Spec.TailnetRef.Name == tn.Name {
				tIns = append(tIns, in)
			}
		}
		for _, st := range sites.Items {
			if st.Spec.TailnetRef.Name == tn.Name {
				tSites = append(tSites, st)
			}
		}
		data, err := s.dir.get(ctx, tn.Name)
		dataByTailnet[tn.Name] = data
		m := buildMap(tn, tIns, tSites, data, err)
		o.Maps = append(o.Maps, m)
		if m.Problem {
			o.Counts.Map.Incomplete = true
			o.Counts.Tags.Incomplete = true
		}
		if err != nil && len(tIns) > 0 {
			o.Counts.Ingresses.Incomplete = true
		}
		for _, tag := range m.Tags {
			o.Counts.Tags.add(tag.Nodes)
			o.Counts.Map.add(tag.Nodes)
		}
	}
	for i := range o.Ingresses {
		in := &o.Ingresses[i]
		data, mapped := dataByTailnet[in.Tailnet]
		in.Nodes = data.nodeState(in.Tag)
		o.Counts.Ingresses.add(in.Ready, in.Nodes)
		if mapped {
			o.Counts.Map.add(in.Ready, in.Nodes)
		}
	}
	for _, site := range o.Sites {
		o.Counts.Sites.add(site.Ready)
		if _, mapped := dataByTailnet[site.Tailnet]; mapped {
			o.Counts.Map.add(site.Ready)
		}
	}
	slices.SortFunc(o.Maps, func(a, b tailnetMap) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(o.Tailnets, func(a, b tailnetRow) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(o.Spokes, func(a, b spokeRow) int { return strings.Compare(a.Tailnet+"/"+a.Name, b.Tailnet+"/"+b.Name) })
	slices.SortFunc(o.Ingresses, func(a, b ingressRow) int {
		return strings.Compare(a.Namespace+"/"+a.Name, b.Namespace+"/"+b.Name)
	})
	slices.SortFunc(o.Sites, func(a, b siteRow) int { return strings.Compare(a.Tailnet+"/"+a.Name, b.Tailnet+"/"+b.Name) })
	for _, g := range o.Gateways {
		o.Counts.Gateways.add(g.Ready, g.Workload)
		if g.Stale {
			o.Needs.Gateways = append(o.Needs.Gateways, g)
		}
	}
	for _, sp := range o.Spokes {
		if sp.Pending {
			o.Needs.Spokes = append(o.Needs.Spokes, sp)
		}
		if sp.Access.Waiting != "" {
			o.Needs.Access = append(o.Needs.Access, sp)
		}
	}
	return o, nil
}

func (s *Server) overviewPage(w http.ResponseWriter, r *http.Request, sess *session) {
	o, err := s.loadOverview(r.Context(), s.audit != nil && sess.Role == roleAdmin)
	if err != nil {
		s.log.Info("overview read failed")
		s.message(w, r, http.StatusServiceUnavailable, "Overview unavailable", "The console cannot read the cluster state right now.")
		return
	}
	s.render(w, http.StatusOK, "overview", page{Title: "Overview", Session: sess, Body: o})
}
