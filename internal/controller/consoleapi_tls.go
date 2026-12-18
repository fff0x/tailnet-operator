package controller

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"maps"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/cert"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"tsunaro.io/tailnet-operator/internal/certificates"
)

const (
	// certLifetime is how long an issued certificate is good for, certRenewBefore how early the
	// next one is made, and certOverlap how long both are served by somebody: long enough for
	// every replica to see the new Secret and every console to see the new CA.
	certLifetime      = 365 * 24 * time.Hour
	certRenewBefore   = 30 * 24 * time.Hour
	certOverlap       = time.Hour
	promoteAnnotation = "tsunaro.io/promote-after"
)

// servingNames derives everything from the Service name: the Secret with the pair in use, the
// ConfigMap with the certificates of the issuing CAs, and the only name the certificate is for.
func servingNames(service, namespace string) (secret, bundle, dnsName string) {
	return service + "-tls", service + "-ca", service + "." + namespace + ".svc"
}

// certIssuer makes one server certificate. The returned PEM holds the leaf and behind it the
// certificate of the CA that signed it; that CA exists for this one certificate and its key is
// gone when the call returns.
type certIssuer func(dnsName string, maxAge time.Duration) (certPEM, keyPEM []byte, err error)

func issueServingCert(dnsName string, maxAge time.Duration) ([]byte, []byte, error) {
	return cert.GenerateSelfSignedCertKeyWithOptions(cert.SelfSignedCertKeyOptions{Host: dnsName, MaxAge: maxAge})
}

// certState is what the cluster holds: the data of the Secret, the time its annotation names, and
// the bundle of the ConfigMap.
type certState struct {
	Data    map[string][]byte
	Promote string
	Bundle  []byte
}

func (s certState) equal(other certState) bool {
	return maps.EqualFunc(s.Data, other.Data, bytes.Equal) && s.Promote == other.Promote && bytes.Equal(s.Bundle, other.Bundle)
}

// ServingCert keeps the certificate of one Service of the operator: the console API, and the
// broker where the chart asks for TLS. The operator is its own certificate authority: one CA per
// certificate, used once and then forgotten, so a leaked key signs nothing else. Only the leader
// issues; every replica serves what the Secret holds.
type ServingCert struct {
	Client    client.Client
	Namespace string
	Service   string
	// Now and Issue exist for the tests; both are optional.
	Now   func() time.Time
	Issue certIssuer

	mu      sync.Mutex
	version string // resourceVersion of the Secret the cached pair was parsed from
	cached  *tls.Certificate
}

func (c *ServingCert) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *ServingCert) issue() certIssuer {
	if c.Issue != nil {
		return c.Issue
	}
	return issueServingCert
}

// Start issues and rotates while this replica is the leader. A failure never ends the loop: the
// next tick tries again, and meanwhile every replica keeps serving the pair it has.
// ServingCert is only a Runnable, so the manager runs it after leader election.
func (c *ServingCert) Start(ctx context.Context) error {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		c.step(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// step reads the three objects, computes what they should hold and writes what changed. The
// ConfigMap goes first: a console must know the CA before a replica serves its certificate.
func (c *ServingCert) step(ctx context.Context) {
	log := logf.FromContext(ctx).WithName("serving-cert")
	secretName, bundleName, dnsName := servingNames(c.Service, c.Namespace)
	var svc corev1.Service
	if err := c.Client.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: c.Service}, &svc); err != nil {
		log.Info("Service unavailable", "service", c.Service, "error", err.Error())
		return
	}
	var secret corev1.Secret
	if err := c.Client.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: secretName}, &secret); err != nil && !apierrors.IsNotFound(err) {
		log.Info("certificate Secret unreadable", "error", err.Error())
		return
	}
	var bundle corev1.ConfigMap
	if err := c.Client.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: bundleName}, &bundle); err != nil && !apierrors.IsNotFound(err) {
		log.Info("CA ConfigMap unreadable", "error", err.Error())
		return
	}
	have := certState{Data: secret.Data, Promote: secret.Annotations[promoteAnnotation], Bundle: []byte(bundle.Data["ca.crt"])}
	want, event, err := planCert(c.now(), dnsName, have, c.issue())
	if err != nil {
		log.Info("issuing the certificate failed", "service", c.Service)
		return
	}
	if have.equal(want) {
		return
	}
	bundle.Name, bundle.Namespace = bundleName, c.Namespace
	bundle.Data = map[string]string{"ca.crt": string(want.Bundle)}
	if err := c.write(ctx, &svc, &bundle); err != nil {
		log.Info("writing the CA ConfigMap failed", "error", err.Error())
		return
	}
	secret.Name, secret.Namespace, secret.Type = secretName, c.Namespace, corev1.SecretTypeTLS
	secret.Data = want.Data
	if secret.Annotations == nil {
		secret.Annotations = map[string]string{}
	}
	secret.Annotations[promoteAnnotation] = want.Promote
	if want.Promote == "" {
		delete(secret.Annotations, promoteAnnotation)
	}
	// ponytail: while the Secret cannot be written, every tick issues a key pair and rewrites
	// the ConfigMap, once a minute. Upgrade path: keep the unwritten pair and offer it again.
	if err := c.write(ctx, &svc, &secret); err != nil {
		log.Info("writing the certificate Secret failed", "error", err.Error())
		return
	}
	if event != "" {
		expiry := ""
		if pair := validPair(c.now(), dnsName, want.Data["tls.crt"], want.Data["tls.key"]); pair != nil {
			expiry = pair.Leaf.NotAfter.UTC().Format(time.RFC3339)
		}
		log.Info("certificate "+event, "service", c.Service, "expires", expiry)
	}
}

// write creates the object or updates it with the resourceVersion it was read at; a conflict
// waits for the next tick. Both objects belong to the Service and go with it.
func (c *ServingCert) write(ctx context.Context, svc *corev1.Service, obj client.Object) error {
	if err := controllerutil.SetOwnerReference(svc, obj, c.Client.Scheme()); err != nil {
		return err
	}
	labels := obj.GetLabels()
	if labels == nil {
		labels = map[string]string{}
	}
	labels["app.kubernetes.io/managed-by"] = fieldOwner
	obj.SetLabels(labels)
	if obj.GetResourceVersion() == "" {
		return c.Client.Create(ctx, obj)
	}
	return c.Client.Update(ctx, obj)
}

// GetCertificate serves the pair of the Secret. It parses once per resourceVersion but checks the
// validity interval at every handshake; without a valid pair the handshake fails. There is no
// plaintext fallback, and no error carries key material.
func (c *ServingCert) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	secretName, _, dnsName := servingNames(c.Service, c.Namespace)
	var secret corev1.Secret
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Client.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: secretName}, &secret); err != nil {
		return nil, certificates.ErrInvalid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cached == nil || c.version != secret.ResourceVersion {
		pair, err := certificates.ParseServingPair(secret.Data["tls.crt"], secret.Data["tls.key"], dnsName)
		if err != nil {
			c.cached, c.version = nil, ""
			return nil, certificates.ErrInvalid
		}
		c.cached, c.version = pair, secret.ResourceVersion
	}
	now := c.now()
	if now.Before(c.cached.Leaf.NotBefore) || now.After(c.cached.Leaf.NotAfter) {
		return nil, certificates.ErrInvalid
	}
	return c.cached, nil
}

// validPair accepts a pair only when it is for this name and in its validity interval now.
func validPair(now time.Time, dnsName string, certPEM, keyPEM []byte) *tls.Certificate {
	pair, err := certificates.ParseServingPair(certPEM, keyPEM, dnsName)
	if err != nil || now.Before(pair.Leaf.NotBefore) || now.After(pair.Leaf.NotAfter) {
		return nil
	}
	return pair
}

// planCert is one step of the certificate's life, without touching the cluster. It issues at most
// one certificate per step:
//   - no usable pair (none, unreadable, expired, another name): issue one and use it at once.
//   - a pair that expires within certRenewBefore: issue the next one, add its CA to the bundle
//     and note when it takes over, which is an hour later. Until then nothing else changes.
//   - after that time: the next pair becomes the current one.
//
// The bundle holds the CA of the pair the Secret had when the step began and the CAs of the
// pairs it has after the step, nothing else. A console trusts what a replica serves before and
// after the write, and a step whose Secret write fails leaves no CA behind.
func planCert(now time.Time, dnsName string, have certState, issue certIssuer) (certState, string, error) {
	want := certState{Data: maps.Clone(have.Data), Promote: have.Promote, Bundle: have.Bundle}
	if want.Data == nil {
		want.Data = map[string][]byte{}
	}
	current := validPair(now, dnsName, want.Data["tls.crt"], want.Data["tls.key"])
	next := validPair(now, dnsName, want.Data["next.crt"], want.Data["next.key"])
	held := caOf(current)
	event := ""
	switch {
	case current == nil:
		certPEM, keyPEM, err := issue(dnsName, certLifetime)
		if err != nil {
			return certState{}, "", fmt.Errorf("issue certificate: %w", err)
		}
		want.Data = map[string][]byte{"tls.crt": certPEM, "tls.key": keyPEM}
		current, next, event = validPair(now, dnsName, certPEM, keyPEM), nil, "issued"
	case next != nil:
		switch at, err := time.Parse(time.RFC3339, have.Promote); {
		case err != nil:
			// A next pair whose time nobody can read keeps the pair and gets a new time, an
			// hour from now, instead of taking over at once.
			want.Promote, event = now.Add(certOverlap).Format(time.RFC3339), "next rescheduled"
		case !now.Before(at):
			want.Data["tls.crt"], want.Data["tls.key"] = want.Data["next.crt"], want.Data["next.key"]
			current, next, event = next, nil, "promoted"
		}
	case now.Add(certRenewBefore).After(current.Leaf.NotAfter):
		certPEM, keyPEM, err := issue(dnsName, certLifetime)
		if err != nil {
			return certState{}, "", fmt.Errorf("issue certificate: %w", err)
		}
		want.Data["next.crt"], want.Data["next.key"] = certPEM, keyPEM
		want.Promote = now.Add(certOverlap).Format(time.RFC3339)
		next, event = validPair(now, dnsName, certPEM, keyPEM), "next issued"
	}
	if next == nil {
		delete(want.Data, "next.crt")
		delete(want.Data, "next.key")
		want.Promote = ""
	}
	want.Bundle = joinCAs(held, caOf(current), caOf(next))
	return want, event, nil
}

// caOf is the certificate of the CA that signed the pair: the last one of its chain.
func caOf(pair *tls.Certificate) []byte {
	if pair == nil || len(pair.Certificate) == 0 {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[len(pair.Certificate)-1]})
}

// joinCAs puts the CA certificates behind each other, each one once.
func joinCAs(cas ...[]byte) []byte {
	var out []byte
	for _, ca := range cas {
		if len(ca) > 0 && !bytes.Contains(out, ca) {
			out = append(out, ca...)
		}
	}
	return out
}
