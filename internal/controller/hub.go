package controller

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/broker"
	"tsunaro.io/tailnet-operator/internal/headscale"
	"tsunaro.io/tailnet-operator/internal/keys"
)

const (
	// annHub marks the working Secret of a spoke: its value is the hub address the token in it
	// is for. An API key carries no such mark.
	annHub = "tsunaro.io/hub"
	// annIssuedAt is when the hub issued the token; with the expiry it gives the half-life.
	annIssuedAt = "tsunaro.io/issued-at"
	hubKeyData  = "key"
)

// hubHTTP sends the token requests. The Headscale client has the same timeout. It follows no
// redirect: a signed request must reach the hub that was named, and nobody else.
var hubHTTP = &http.Client{Timeout: 15 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// directEndpoint is the address of the control server's API.
func directEndpoint(tn *tnv1.Tailnet) string {
	if tn.Spec.APIURL != "" {
		return tn.Spec.APIURL
	}
	return tn.Spec.Server
}

// apiEndpoint is where a Tailnet's Headscale calls go: to the control server, or with spec.hub to
// the hub, which carries them out. The working Secret holds the matching bearer: an API key or
// the hub's token.
func apiEndpoint(tn *tnv1.Tailnet) string {
	if h := tn.Spec.Hub; h != nil {
		return broker.BaseURL(h.URL, hubTailnet(tn), h.Spoke)
	}
	return directEndpoint(tn)
}

// hubTailnet is the name the hub knows the tailnet by.
func hubTailnet(tn *tnv1.Tailnet) string {
	if tn.Spec.Hub.Tailnet != "" {
		return tn.Spec.Hub.Tailnet
	}
	return tn.Name
}

// hubKeySecretName is where a spoke keeps the private part of the key it proves itself to the
// hub with. Deleting the Secret makes a new key, which the hub's admins must approve again.
func hubKeySecretName(tn string) string { return tn + "-hubkey" }

// ensureHubKey returns the seed of the spoke's key and makes the key when there is none. It
// creates and never overwrites: of two controllers that find no key, one creates it and the
// other fails once and reads that key on its retry.
func ensureHubKey(ctx context.Context, c client.Client, scheme *runtime.Scheme, namespace string, tn *tnv1.Tailnet) ([]byte, error) {
	name := hubKeySecretName(tn.Name)
	var s corev1.Secret
	err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &s)
	if apierrors.IsNotFound(err) {
		seed, err := broker.NewKey()
		if err != nil {
			return nil, err
		}
		s = corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: map[string]string{"app.kubernetes.io/managed-by": fieldOwner}},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{hubKeyData: seed},
		}
		if err := controllerutil.SetControllerReference(tn, &s, scheme); err != nil {
			return nil, err
		}
		return seed, c.Create(ctx, &s)
	}
	if err != nil {
		return nil, err
	}
	seed := s.Data[hubKeyData]
	if broker.PublicKey(seed) == "" {
		return nil, fmt.Errorf("Secret %s holds no key under %q; delete it to make a new one", name, hubKeyData)
	}
	return seed, nil
}

// reconcileViaHub is the Tailnet controller's work for a spoke with spec.hub. The spoke holds no
// Headscale API key: it keeps a token of the hub in the working Secret, renews it at half-life,
// and reports whether the hub accepts it.
func (r *TailnetReconciler) reconcileViaHub(ctx context.Context, tn *tnv1.Tailnet) (ctrl.Result, error) {
	token, expires, ok := r.hubToken(ctx, tn)
	const viaHub = "the hub holds the control server's API key; its Tailnet reports this"
	for _, t := range []string{"PolicyMode", "HeadscaleCompatible", "UsersUnique"} {
		setCond(&tn.Status.Conditions, tn.Generation, t, metav1.ConditionUnknown, "ViaHub", viaHub)
	}
	// A spoke sees no user node, so it has nothing to say about their expiry.
	meta.RemoveStatusCondition(&tn.Status.Conditions, "NodeExpiry")
	tn.Status.UserConflicts = 0
	if !splitDNSCondition(ctx, r.Client, tn) {
		ok = false
	}
	// No API key, so no key expiry: the alert on that expiry is for keys that last days, and a
	// token lasts an hour. The ApiKeyValid message names the token's expiry.
	tn.Status.APIKeyExpiresAt = nil
	tn.Status.ObservedGeneration = tn.Generation
	if err := updateObservedStatus(ctx, r.Client, r.Metrics, tn); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{Requeue: true}, nil
		}
		return ctrl.Result{}, err
	}
	// A minute while the spoke waits for the hub; otherwise often enough to notice a withdrawn
	// approval, and at the latest when the token is due.
	requeue := time.Minute
	if ok && token != "" {
		requeue = max(time.Minute, min(time.Until(expires)/2, policyRequeue))
	}
	return ctrl.Result{RequeueAfter: requeue}, nil
}

// hubToken returns the spoke's token and sets ApiReachable and ApiKeyValid. An empty token
// means the spoke has none; ok is false when something has to be tried again soon.
func (r *TailnetReconciler) hubToken(ctx context.Context, tn *tnv1.Tailnet) (token string, expires time.Time, ok bool) {
	l := log.FromContext(ctx)
	invalid := func(reason, msg string) (string, time.Time, bool) {
		setCond(&tn.Status.Conditions, tn.Generation, "ApiKeyValid", metav1.ConditionFalse, reason, msg)
		return "", time.Time{}, false
	}
	reachable := func(yes bool) {
		if yes {
			setCond(&tn.Status.Conditions, tn.Generation, "ApiReachable", metav1.ConditionTrue, "Reachable", "hub reachable")
		} else {
			setCond(&tn.Status.Conditions, tn.Generation, "ApiReachable", metav1.ConditionFalse, "Unreachable", "no answer from the hub at spec.hub.url")
		}
	}
	seed, err := ensureHubKey(ctx, r.Client, r.Scheme, r.OperatorNamespace, tn)
	if err != nil {
		l.Error(err, "hub key")
		return invalid("Error", "hub key: "+err.Error())
	}
	endpoint := apiEndpoint(tn)
	var cur corev1.Secret
	var issued time.Time
	err = r.Get(ctx, types.NamespacedName{Namespace: r.OperatorNamespace, Name: workingSecretName(tn.Name)}, &cur)
	switch {
	case apierrors.IsNotFound(err):
	case err != nil:
		return invalid("Error", "read working Secret: "+err.Error())
	case cur.Annotations[annHub] != endpoint:
		// The Secret holds an API key from before spec.hub, or a token of another hub. Neither
		// may reach this hub as a bearer, so it goes before the first call.
		if cur.Annotations[annHub] == "" {
			r.retireAPIKey(ctx, tn, string(cur.Data[apiKeyData]))
		}
		if err := r.dropWorkingSecret(ctx, &cur); err != nil {
			return invalid("Error", "remove the previous working key: "+err.Error())
		}
	default:
		token = string(cur.Data[apiKeyData])
		expires, _ = time.Parse(time.RFC3339, cur.Annotations[annExpiresAt])
		issued, _ = time.Parse(time.RFC3339, cur.Annotations[annIssuedAt])
	}
	now := time.Now()
	state := keys.Expired
	if token != "" {
		state = keys.Evaluate(expires, expires.Sub(issued), now)
	}
	if state == keys.OK {
		// The hub checks the approval on every call. A read tells whether it still stands.
		_, err := headscale.New(endpoint, token, r.Metrics.Headscale(tn.Name)).GetPolicy(ctx)
		var answer *headscale.StatusError
		switch {
		case err == nil:
			reachable(true)
			setCond(&tn.Status.Conditions, tn.Generation, "ApiKeyValid", metav1.ConditionTrue, "Valid",
				fmt.Sprintf("hub token valid until %s", expires.UTC().Format(time.RFC3339)))
			return token, expires, true
		case headscale.IsUnauthorized(err):
			// Withdrawn, or the key changed: ask again, which tells which.
		case errors.As(err, &answer):
			reachable(true)
			setCond(&tn.Status.Conditions, tn.Generation, "ApiKeyValid", metav1.ConditionFalse, "Error",
				fmt.Sprintf("the hub answered HTTP %d to a policy read; see the hub's Tailnet", answer.Code))
			return token, expires, false
		default:
			reachable(false)
			return token, expires, false
		}
	}
	h := tn.Spec.Hub
	got, code, err := broker.RequestToken(ctx, hubHTTP, h.URL, hubTailnet(tn), h.Spoke, seed, now)
	reachable(err == nil)
	if state == keys.Due && code != http.StatusOK && code != http.StatusAccepted && code != http.StatusUnauthorized {
		// The hub is away or in trouble; the token in hand is good for its second half.
		return token, expires, false
	}
	fingerprint := broker.KeyID(broker.PublicKey(seed))
	switch code {
	case http.StatusOK:
		if err := r.writeHubToken(ctx, tn, endpoint, got.Token, now, got.ExpiresAt); err != nil {
			return invalid("Error", "store the hub token: "+err.Error())
		}
		setCond(&tn.Status.Conditions, tn.Generation, "ApiKeyValid", metav1.ConditionTrue, "Valid",
			fmt.Sprintf("hub token valid until %s", got.ExpiresAt.UTC().Format(time.RFC3339)))
		return got.Token, got.ExpiresAt, true
	case http.StatusAccepted, http.StatusUnauthorized:
		if token != "" {
			if err := r.dropWorkingSecret(ctx, &cur); err != nil {
				return invalid("Error", "remove the refused token: "+err.Error())
			}
		}
		if code == http.StatusAccepted {
			return invalid("HubApprovalPending", fmt.Sprintf("the hub's admins have not approved this cluster's key %s; approve it in the hub's console", fingerprint))
		}
		return invalid("HubRefused", fmt.Sprintf("the hub refused the token request for spoke %q of tailnet %q with key %s: the hub must list the spoke under policy.spokes, read this cluster's fragment ConfigMap, and agree on the time within %s; a request must also be newer than the last one the hub answered, so a clock that was set back is refused until it has caught up",
			h.Spoke, hubTailnet(tn), fingerprint, broker.MaxSkew))
	case 0:
		return invalid("Error", "no answer from the hub at spec.hub.url")
	}
	return invalid("Error", fmt.Sprintf("the hub answered HTTP %d to the token request", code))
}

// retireAPIKey expires the API key a Tailnet worked with before spec.hub, with that key and at
// the control server. One try: a key that stays expires on its own.
func (r *TailnetReconciler) retireAPIKey(ctx context.Context, tn *tnv1.Tailnet, key string) {
	if prefix := headscale.PrefixOf(key); prefix != "" {
		_ = headscale.New(directEndpoint(tn), key, r.Metrics.Headscale(tn.Name)).ExpireAPIKey(ctx, prefix)
	}
}

func (r *TailnetReconciler) dropWorkingSecret(ctx context.Context, s *corev1.Secret) error {
	return client.IgnoreNotFound(r.Delete(ctx, s, client.Preconditions{UID: &s.UID}))
}

func (r *TailnetReconciler) writeHubToken(ctx context.Context, tn *tnv1.Tailnet, endpoint, token string, issued, expires time.Time) error {
	s := &corev1.Secret{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      workingSecretName(tn.Name),
			Namespace: r.OperatorNamespace,
			Labels:    map[string]string{"app.kubernetes.io/managed-by": fieldOwner},
			Annotations: map[string]string{
				annExpiresAt: expires.UTC().Format(time.RFC3339),
				annIssuedAt:  issued.UTC().Format(time.RFC3339),
				annHub:       endpoint,
			},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{apiKeyData: []byte(token)},
	}
	if err := controllerutil.SetControllerReference(tn, s, r.Scheme); err != nil {
		return err
	}
	return ssaApply(ctx, r.Client, s)
}
