package controller

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
	"tsunaro.io/tailnet-operator/internal/broker"
	"tsunaro.io/tailnet-operator/internal/headscale"
	operatormetrics "tsunaro.io/tailnet-operator/internal/metrics"
)

const (
	// brokerSecretName holds the key the hub signs its tokens with. Every replica reads the same
	// Secret, so each verifies a token another issued. Deleting it ends every token at once.
	brokerSecretName = "tailnet-broker-signing-key"
	brokerSecretData = "key"
	// defaultTokenLifetime applies to a spoke without policy.spokes[].tokenLifetime.
	defaultTokenLifetime = time.Hour
)

// Broker is the hub's side of spec.hub: it answers the token requests and the Headscale calls
// of the spokes under policy.spokes with what the hub's Tailnets hold. Every replica serves it.
// All it reads comes from the informer cache, so a request costs the API server nothing; a token
// it issues costs one write to the Tailnet, which records the request it answers.
type Broker struct {
	Client            client.Client
	OperatorNamespace string
	Metrics           *operatormetrics.Metrics
}

// Handler returns the handler of the broker's listener.
func (b *Broker) Handler() http.Handler {
	return (&broker.Handler{Backend: b, Now: time.Now, Observe: b.Metrics.Broker}).Routes()
}

// Spoke implements broker.Backend.
func (b *Broker) Spoke(ctx context.Context, tailnet, spoke string) (*broker.Spoke, error) {
	var tn tnv1.Tailnet
	if err := b.Client.Get(ctx, types.NamespacedName{Name: tailnet}, &tn); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	i := slices.IndexFunc(tn.Spec.Policy.Spokes, func(s tnv1.SpokeRef) bool { return s.Name == spoke })
	// A Tailnet with spec.hub holds a token of its own hub, no API key: it brokers for nobody.
	if i < 0 || tn.Spec.Hub != nil {
		return nil, nil
	}
	sp := &tn.Spec.Policy.Spokes[i]
	out := &broker.Spoke{TagPatterns: spokeTagPatterns(sp), TokenLifetime: defaultTokenLifetime,
		PublishedKey: spokeStatusOf(&tn, spoke).HubKey,
		ApprovedKey:  broker.ParseState(tn.Annotations[broker.Annotation])[spoke].Approved}
	if sp.TokenLifetime != nil && sp.TokenLifetime.Duration > 0 {
		out.TokenLifetime = sp.TokenLifetime.Duration
	}
	fragment, err := readSpokeFragmentCopy(ctx, b.Client, b.OperatorNamespace, spokeCopyName(spoke, "approved"), tn.UID)
	if err != nil {
		return nil, err
	}
	out.Fragment = fragment
	if key, err := readWorkingKey(ctx, b.Client, b.OperatorNamespace, tn.Name); err == nil {
		out.Headscale = headscale.New(apiEndpoint(&tn), key, b.Metrics.Headscale(tn.Name))
	}
	return out, nil
}

// Secret implements broker.Backend. The first call creates the signing key. Create, never
// apply: of two replicas that find none, one creates it and the other fails this one request.
func (b *Broker) Secret(ctx context.Context) ([]byte, error) {
	var s corev1.Secret
	err := b.Client.Get(ctx, types.NamespacedName{Namespace: b.OperatorNamespace, Name: brokerSecretName}, &s)
	if apierrors.IsNotFound(err) {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		s = corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: brokerSecretName, Namespace: b.OperatorNamespace, Labels: map[string]string{"app.kubernetes.io/managed-by": fieldOwner}},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{brokerSecretData: key},
		}
		return key, b.Client.Create(ctx, &s)
	}
	if err != nil {
		return nil, err
	}
	if len(s.Data[brokerSecretData]) < 32 {
		return nil, errors.New("signing key Secret holds no key; delete it to make a new one")
	}
	return s.Data[brokerSecretData], nil
}

// RecordRequest implements broker.Backend.
func (b *Broker) RecordRequest(ctx context.Context, tailnet, spoke, key string, at time.Time) error {
	var tn tnv1.Tailnet
	if err := b.Client.Get(ctx, types.NamespacedName{Name: tailnet}, &tn); err != nil {
		return err
	}
	return changeSpokeKeys(ctx, b.Client, &tn, func(s broker.State) bool { return s.Request(spoke, key, at) })
}

// Seen implements broker.Backend. The write carries the resource version, so the API server
// holds the lock: a second replica with a stale record fails and issues no second token.
func (b *Broker) Seen(ctx context.Context, tailnet, spoke string, at time.Time) (bool, error) {
	var tn tnv1.Tailnet
	if err := b.Client.Get(ctx, types.NamespacedName{Name: tailnet}, &tn); err != nil {
		return false, err
	}
	var fresh bool
	err := changeSpokeKeys(ctx, b.Client, &tn, func(s broker.State) bool {
		fresh = s.Seen(spoke, at)
		return fresh
	})
	return fresh, err
}

// changeSpokeKeys applies change to the Tailnet's record of spoke keys and writes it when change
// reports a difference. The record of all spokes is one annotation, so the write carries the
// resource version: of two writers that read the same record, the second fails with a conflict.
func changeSpokeKeys(ctx context.Context, c client.Client, tn *tnv1.Tailnet, change func(broker.State) bool) error {
	state := broker.ParseState(tn.Annotations[broker.Annotation])
	if !change(state) {
		return nil
	}
	before := tn.DeepCopy()
	if tn.Annotations == nil {
		tn.Annotations = map[string]string{}
	}
	if text := state.Encode(); text != "" {
		tn.Annotations[broker.Annotation] = text
	} else {
		delete(tn.Annotations, broker.Annotation)
	}
	return c.Patch(ctx, tn, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))
}
