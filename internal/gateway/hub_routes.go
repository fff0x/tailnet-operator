package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
)

const (
	// HubRoutesKey is the data key of the ConfigMap a hub writes a spoke's routes into: a JSON
	// object from Headscale node ID to a list of prefixes.
	HubRoutesKey = "routes"
	// MaxHubRoutes bounds the routes a hub may name for one node.
	MaxHubRoutes = 256
)

var (
	// ErrHubRoutesMissing: the ConfigMap of routes.fromHub does not exist.
	ErrHubRoutesMissing = errors.New("hub routes: ConfigMap missing")
	// ErrHubRoutesNotPublished: the ConfigMap has no entry for the node of this gateway.
	ErrHubRoutesNotPublished = errors.New("hub routes: no entry for this node")
	// ErrHubRoutesInvalid: the ConfigMap could not be read, its document is no JSON object of
	// lists, or the entry of this node has more than MaxHubRoutes routes.
	ErrHubRoutesInvalid = errors.New("hub routes: document invalid")
)

// HubRoutes is the entry of one node, split by the limit of the spoke.
type HubRoutes struct {
	Accepted []string // canonical IPv4 prefixes inside routes.fromHub.allowed, in document order
	Rejected []string // everything else; never advertised
}

// SplitHubRoutes reads the entry of nodeID from doc and splits it by allowed. A route counts when
// it is a canonical IPv4 prefix that PlanRoutes accepts and lies inside one allowed network; a
// fresh gateway is IPv4 only, so a route of another family is rejected, not an error.
func SplitHubRoutes(doc, nodeID string, allowed []tnv1.GatewayPrefix) (HubRoutes, error) {
	if doc == "" {
		return HubRoutes{}, ErrHubRoutesNotPublished
	}
	var byNode map[string][]string
	if err := json.Unmarshal([]byte(doc), &byNode); err != nil {
		return HubRoutes{}, ErrHubRoutesInvalid
	}
	entry, ok := byNode[nodeID]
	if !ok {
		return HubRoutes{}, ErrHubRoutesNotPublished
	}
	if len(entry) > MaxHubRoutes {
		return HubRoutes{}, ErrHubRoutesInvalid
	}
	var limits []netip.Prefix
	for _, a := range allowed {
		if p, ok := routePrefix(string(a)); ok {
			limits = append(limits, p)
		}
	}
	var out HubRoutes
	for _, route := range entry {
		p, ok := routePrefix(route)
		inside := false
		for _, l := range limits {
			inside = inside || ok && l.Bits() <= p.Bits() && l.Contains(p.Addr())
		}
		if ok && p.Addr().Is4() && inside {
			out.Accepted = append(out.Accepted, route)
		} else {
			out.Rejected = append(out.Rejected, route)
		}
	}
	return out, nil
}

// ReadHubRoutes returns the routes the hub names for g. Without routes.fromHub, and before the
// gateway has a node, there are none. c MUST use uncached reads.
func ReadHubRoutes(ctx context.Context, c client.Client, namespace string, g *tnv1.TailnetGateway) (HubRoutes, error) {
	if g.Spec.Routes.FromHub == nil || g.Status.NodeID == "" {
		return HubRoutes{}, nil
	}
	cm := &corev1.ConfigMap{}
	switch err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: string(g.Spec.Routes.FromHub.ConfigMap)}, cm); {
	case apierrors.IsNotFound(err):
		return HubRoutes{}, ErrHubRoutesMissing
	case err != nil:
		return HubRoutes{}, fmt.Errorf("%w: ConfigMap not readable", ErrHubRoutesInvalid)
	}
	return SplitHubRoutes(cm.Data[HubRoutesKey], g.Status.NodeID, g.Spec.Routes.FromHub.Allowed)
}
