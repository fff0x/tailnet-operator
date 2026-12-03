package controller

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/headscale"
	"tsunaro.io/tailnet-operator/internal/keys"
	operatormetrics "tsunaro.io/tailnet-operator/internal/metrics"
)

const (
	annExpiresAt = "tsunaro.io/expires-at"
	annPrefix    = "tsunaro.io/prefix"
	apiKeyData   = "apiKey"
)

// TailnetReconciler owns the working API key for one control server: it mints one from the bootstrap
// key, then rotates it at half-life, always verifying the new key before expiring the old.
type TailnetReconciler struct {
	Metrics *operatormetrics.Metrics
	client.Client
	Scheme            *runtime.Scheme
	OperatorNamespace string
}

// workingSecretName is where the self-managed API key lives. Not in GitOps, so Flux never reverts a
// rotation.
func workingSecretName(tn string) string { return tn + "-apikey" }

// apiKeyFor resolves the current working API key for a Tailnet, minting or rotating as needed, and
// returns the key plus its expiry. It is the single entry point both reconcilers use.
func (r *TailnetReconciler) apiKeyFor(ctx context.Context, tn *tnv1.Tailnet) (string, time.Time, error) {
	apiURL := apiEndpoint(tn)
	lifetime := tn.Spec.APIKeyLifetime.Duration
	if lifetime == 0 {
		lifetime = 720 * time.Hour
	}
	now := time.Now()

	// Current working secret, if any.
	var cur corev1.Secret
	haveCur := false
	if err := r.Get(ctx, types.NamespacedName{Namespace: r.OperatorNamespace, Name: workingSecretName(tn.Name)}, &cur); err == nil {
		haveCur = true
	} else if !apierrors.IsNotFound(err) {
		return "", time.Time{}, err
	}

	var (
		curKey    string
		curExpiry time.Time
		curPrefix string
	)
	// A token of a hub, left from a time with spec.hub, is no API key: start from the bootstrap key.
	if haveCur && cur.Annotations[annHub] == "" {
		curKey = string(cur.Data[apiKeyData])
		curPrefix = headscale.PrefixOf(curKey)
		if s := cur.Annotations[annExpiresAt]; s != "" {
			curExpiry, _ = time.Parse(time.RFC3339, s)
		}
		// Older operators copied modern hskey-api tokens into this metadata field. Repair
		// metadata even when rotation is not due, without changing the key or its lifetime.
		if cur.Annotations[annPrefix] != curPrefix {
			before := cur.DeepCopy()
			if cur.Annotations == nil {
				cur.Annotations = map[string]string{}
			}
			cur.Annotations[annPrefix] = curPrefix
			if err := r.Patch(ctx, &cur, client.MergeFrom(before)); err != nil {
				return "", time.Time{}, fmt.Errorf("repair working key prefix: %w", err)
			}
		}
	}

	switch keys.Evaluate(curExpiry, lifetime, now) {
	case keys.OK:
		return curKey, curExpiry, nil

	case keys.Due:
		// Rotate with the still-valid current key, verify, then expire the old prefix.
		newKey, newExp, err := r.mintAndVerify(ctx, apiURL, curKey, lifetime, now, r.Metrics.Headscale(tn.Name))
		if err != nil {
			// Current key is still valid until curExpiry; keep using it and retry next reconcile.
			return curKey, curExpiry, err
		}
		if err := r.writeWorkingSecret(ctx, tn, newKey, newExp); err != nil {
			return "", time.Time{}, err
		}
		if curPrefix != "" {
			// Best-effort: a lingering old key expires on its own at worst.
			_ = headscale.New(apiURL, newKey, r.Metrics.Headscale(tn.Name)).ExpireAPIKey(ctx, curPrefix)
		}
		return newKey, newExp, nil

	default: // Expired or none: bootstrap from the read-only start key.
		bootstrap, err := r.bootstrapKey(ctx, tn)
		if err != nil {
			return "", time.Time{}, err
		}
		newKey, newExp, err := r.mintAndVerify(ctx, apiURL, bootstrap, lifetime, now, r.Metrics.Headscale(tn.Name))
		if err != nil {
			return "", time.Time{}, err
		}
		if err := r.writeWorkingSecret(ctx, tn, newKey, newExp); err != nil {
			return "", time.Time{}, err
		}
		return newKey, newExp, nil
	}
}

// mintAndVerify creates a working key with authKey and confirms the NEW key works before returning
// it. This is the guard against a rotation that locks the operator out: nothing is stored or expired
// until the replacement has served a real request.
func (r *TailnetReconciler) mintAndVerify(ctx context.Context, apiURL, authKey string, lifetime time.Duration, now time.Time, observers ...headscale.Observer) (string, time.Time, error) {
	exp := now.Add(lifetime)
	newKey, err := headscale.New(apiURL, authKey, observers...).CreateAPIKey(ctx, exp)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("mint api key: %w", err)
	}
	if _, err := headscale.New(apiURL, newKey, observers...).ListAPIKeys(ctx); err != nil {
		// The new key does not work; expire it so it does not linger, and fail.
		_ = headscale.New(apiURL, authKey, observers...).ExpireAPIKey(ctx, headscale.PrefixOf(newKey))
		return "", time.Time{}, fmt.Errorf("verify new api key: %w", err)
	}
	return newKey, exp, nil
}

func (r *TailnetReconciler) bootstrapKey(ctx context.Context, tn *tnv1.Tailnet) (string, error) {
	ref := tn.Spec.APISecretRef
	if ref == nil {
		return "", errors.New("spec.apiSecretRef is not set")
	}
	var s corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: r.OperatorNamespace, Name: ref.Name}, &s); err != nil {
		return "", fmt.Errorf("read bootstrap secret %s: %w", ref.Name, err)
	}
	key := ref.Key
	if key == "" {
		key = "apiKey"
	}
	v := string(s.Data[key])
	if v == "" {
		return "", fmt.Errorf("bootstrap secret %s has no key %q", ref.Name, key)
	}
	return v, nil
}

func (r *TailnetReconciler) writeWorkingSecret(ctx context.Context, tn *tnv1.Tailnet, key string, exp time.Time) error {
	s := &corev1.Secret{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      workingSecretName(tn.Name),
			Namespace: r.OperatorNamespace,
			Labels:    map[string]string{"app.kubernetes.io/managed-by": fieldOwner},
			Annotations: map[string]string{
				annExpiresAt: exp.UTC().Format(time.RFC3339),
				annPrefix:    headscale.PrefixOf(key),
			},
		},
		Type:       corev1.SecretTypeOpaque,
		StringData: map[string]string{apiKeyData: key},
	}
	if err := controllerutil.SetControllerReference(tn, s, r.Scheme); err != nil {
		return err
	}
	return ssaApply(ctx, r.Client, s)
}

// Reconcile keeps the working API key valid and reports reachability + key validity.
func (r *TailnetReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	l := log.FromContext(ctx)
	var tn tnv1.Tailnet
	if err := r.Get(ctx, req.NamespacedName, &tn); err != nil {
		if apierrors.IsNotFound(err) {
			r.Metrics.Delete("Tailnet", req.Namespace, req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if tn.Spec.Hub != nil {
		return r.reconcileViaHub(ctx, &tn)
	}
	apiURL := apiEndpoint(&tn)

	key, exp, err := r.apiKeyFor(ctx, &tn)
	if err != nil {
		l.Error(err, "api key lifecycle")
		setCond(&tn.Status.Conditions, tn.Generation, "ApiKeyValid", metav1.ConditionFalse, "Error", err.Error())
		setPreflightConditions(&tn, headscale.Capabilities{}, err)
		_ = updateObservedStatus(ctx, r.Client, r.Metrics, &tn)
		return ctrl.Result{RequeueAfter: time.Minute}, nil
	}

	// Reachability and key validity are two questions: /health answers without a key and fails when
	// Headscale has lost its database (which it otherwise masks as 401 on every call); only a healthy
	// server can tell us whether the working key is accepted.
	hs := headscale.New(apiURL, key, r.Metrics.Headscale(tn.Name))
	ok := healthConditions(ctx, hs, &tn, exp)
	if !preflightConditions(ctx, hs, &tn) {
		ok = false
	}
	userConditions(ctx, hs, &tn)
	nodeExpiryCondition(ctx, hs, &tn)
	if !splitDNSCondition(ctx, r.Client, &tn) {
		ok = false // requeue in a minute so a Headscale DNS fix shows up promptly
	}

	et := metav1.NewTime(exp)
	tn.Status.APIKeyExpiresAt = &et
	tn.Status.ObservedGeneration = tn.Generation

	if err := updateObservedStatus(ctx, r.Client, r.Metrics, &tn); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{Requeue: true}, nil // another controller wrote the status; re-read and retry
		}
		return ctrl.Result{}, err
	}

	// Requeue before half-life so rotation is timely even without other events.
	lifetime := tn.Spec.APIKeyLifetime.Duration
	if lifetime == 0 {
		lifetime = 720 * time.Hour
	}
	// Capped at policyRequeue so ApiReachable/ApiKeyValid stay live instead of freezing for weeks.
	requeue := min(time.Until(exp.Add(-lifetime/2)), policyRequeue)
	if requeue < time.Minute || !ok {
		requeue = time.Minute
	}
	return ctrl.Result{RequeueAfter: requeue}, nil
}

// healthConditions sets ApiReachable from GET /health and, only on a healthy server, ApiKeyValid from
// GET /api/v1/apikey with the working key. Policy availability is not a key-validity signal.
// Returns false when either failed so the caller re-checks
// in a minute. While the server is down the key verdict is unknown and the last one is kept.
func healthConditions(ctx context.Context, hs *headscale.Client, tn *tnv1.Tailnet, exp time.Time) bool {
	if err := hs.Health(ctx); err != nil {
		reason := "Unreachable"
		var se *headscale.StatusError
		if errors.As(err, &se) {
			reason = "Unhealthy" // answered, but reports a failed database ping
		}
		setCond(&tn.Status.Conditions, tn.Generation, "ApiReachable", metav1.ConditionFalse, reason, err.Error())
		return false
	}
	setCond(&tn.Status.Conditions, tn.Generation, "ApiReachable", metav1.ConditionTrue, "Reachable", "control API reachable")
	if _, err := hs.ListAPIKeys(ctx); err != nil {
		reason := "Error"
		if headscale.IsUnauthorized(err) {
			reason = "Rejected"
		}
		setCond(&tn.Status.Conditions, tn.Generation, "ApiKeyValid", metav1.ConditionFalse, reason, err.Error())
		return false
	}
	setCond(&tn.Status.Conditions, tn.Generation, "ApiKeyValid", metav1.ConditionTrue, "Valid",
		fmt.Sprintf("working key valid until %s", exp.UTC().Format(time.RFC3339)))
	return true
}

// readyReason is the current reason of the Ready condition, or "" when it is not set yet.
func readyReason(conds []metav1.Condition) string {
	if c := meta.FindStatusCondition(conds, "Ready"); c != nil {
		return c.Reason
	}
	return ""
}

// readyMemory holds the Ready reason this process last determined per object. The informer cache
// can still carry the status from before the last write, so a reconcile that starts right after it
// would otherwise report a stale from-reason, or miss a flip.
var readyMemory sync.Map // readyKey -> readyEntry

type readyKey struct {
	kind string
	name types.NamespacedName
}

type readyEntry struct {
	uid    types.UID
	reason string
}

// emitReadyChange records an event whenever a resource's Ready reason flips, so an operator sees
// transitions (e.g. Granted -> SourceTagUnknown, or back to Ready) in `kubectl describe` without
// scraping controller logs. The from-reason is the one this process last determined for the same
// object (same UID); without one, statusReason, the reason read with the object, counts. No event
// on an unchanged reason.
func emitReadyChange(rec record.EventRecorder, obj client.Object, kind, statusReason, newReason string) {
	key := readyKey{kind, client.ObjectKeyFromObject(obj)}
	oldReason := statusReason
	if v, ok := readyMemory.Load(key); ok && v.(readyEntry).uid == obj.GetUID() {
		oldReason = v.(readyEntry).reason
	}
	readyMemory.Store(key, readyEntry{obj.GetUID(), newReason})
	if rec == nil || oldReason == newReason {
		return
	}
	etype := corev1.EventTypeWarning
	if newReason == "Ready" {
		etype = corev1.EventTypeNormal
	}
	from := oldReason
	if from == "" {
		from = "<none>"
	}
	rec.Eventf(obj, etype, "ReadyChanged", "Ready: %s -> %s", from, newReason)
}

// forgetReady drops the remembered Ready reason of an object that no longer exists.
func forgetReady(kind string, name types.NamespacedName) {
	readyMemory.Delete(readyKey{kind, name})
}

// setCond is meta.SetStatusCondition with the observed generation stamped in.
func setCond(conds *[]metav1.Condition, gen int64, t string, status metav1.ConditionStatus, reason, msg string) {
	meta.SetStatusCondition(conds, metav1.Condition{
		Type:               t,
		Status:             status,
		Reason:             reason,
		Message:            msg,
		ObservedGeneration: gen,
	})
}

// blockingReason returns reason and message of the first condition in order that is False, so a
// roll-up Ready=False names what actually blocks instead of a generic placeholder: the alert
// TailnetResourceNotReady carries the Ready reason as its label. Falls back to NotReady when no
// listed condition is False (a transient status before the first full reconcile).
func blockingReason(conds []metav1.Condition, order ...string) (string, string) {
	for _, t := range order {
		if c := meta.FindStatusCondition(conds, t); c != nil && c.Status == metav1.ConditionFalse {
			return c.Reason, c.Message
		}
	}
	return "NotReady", "waiting for the first complete reconcile"
}

// SetupWithManager registers the Tailnet controller.
func (r *TailnetReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&tnv1.Tailnet{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Owns(&corev1.Secret{}).
		Complete(r)
}
