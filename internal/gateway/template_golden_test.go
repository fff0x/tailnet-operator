package gateway

import (
	"reflect"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"

	tnv1 "tsunaro.io/tailnet-operator/api/v1alpha1"
)

// The Pod template of a gateway without optional containers must not change with an operator
// release: a changed hash marks every running gateway Pod stale (WorkloadCurrent=False/
// PodTemplateStale) although nobody changed its spec. Update this value only together with a
// release note that tells admins to restart their gateway Pods.
const baselineTemplateHash = "a0cce12ab38cb59047a5e07895f5ed77dace7970bcd8417ac8a96cccd0be9880"

func TestPodTemplateHashBaseline(t *testing.T) {
	if got := podTemplateHash(freshStatefulSet(t).Spec.Template); got != baselineTemplateHash {
		t.Fatalf("Pod template of the baseline fixture changed: %s, want %s", got, baselineTemplateHash)
	}
}

// spec.flowEnforcement adds exactly one container and changes nothing else of the template.
func TestFlowEnforcerContainer(t *testing.T) {
	plain := freshStatefulSet(t).Spec.Template
	in := freshFixture()
	in.Gateway.Spec.FlowEnforcement = &tnv1.GatewayFlowEnforcement{Image: "registry.example/tailnet-operator:v0.30.0"}
	plan, err := RenderFresh(in)
	if err != nil {
		t.Fatal(err)
	}
	var with corev1.PodTemplateSpec
	for _, obj := range plan.Objects {
		if sts, ok := obj.(*appsv1.StatefulSet); ok {
			with = sts.Spec.Template
			if sts.Annotations[GatewayTemplateHashAnnotation] != podTemplateHash(with) {
				t.Fatal("template hash annotation does not cover the enforcer")
			}
		}
	}
	if podTemplateHash(with) == baselineTemplateHash {
		t.Fatal("the field did not change the Pod template")
	}
	if len(with.Spec.Containers) != 3 {
		t.Fatalf("%d containers", len(with.Spec.Containers))
	}
	c := with.Spec.Containers[2]
	sc := c.SecurityContext
	if c.Name != "flow-enforcer" || c.Image != "registry.example/tailnet-operator:v0.30.0" || !reflect.DeepEqual(c.Command, []string{"/tailnet-agent"}) ||
		!reflect.DeepEqual(c.Env, []corev1.EnvVar{{Name: "AGENT_MODE", Value: "gateway-enforce"}, {Name: "TS_SOCKET", Value: "/tmp/tailscaled.sock"}}) {
		t.Fatalf("container: %+v", c)
	}
	if *sc.RunAsUser != 0 || *sc.Privileged || *sc.AllowPrivilegeEscalation || !*sc.ReadOnlyRootFilesystem ||
		!reflect.DeepEqual(sc.Capabilities, &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}, Add: []corev1.Capability{"NET_ADMIN"}}) {
		t.Fatalf("security context: %+v", sc)
	}
	if !reflect.DeepEqual(c.VolumeMounts, []corev1.VolumeMount{{Name: "tmp", MountPath: "/tmp", ReadOnly: true}}) {
		t.Fatalf("mounts: %+v", c.VolumeMounts)
	}
	probe := c.ReadinessProbe
	if probe == nil || probe.HTTPGet == nil || probe.HTTPGet.Path != "/healthz" || probe.HTTPGet.Port.StrVal != "enforcer-health" ||
		len(c.Ports) != 1 || c.Ports[0].Name != "enforcer-health" || c.Ports[0].ContainerPort != 8081 {
		t.Fatalf("probe %+v ports %+v", probe, c.Ports)
	}
	// Everything but the added container is the baseline.
	with.Spec.Containers = with.Spec.Containers[:2]
	if podTemplateHash(with) != podTemplateHash(plain) {
		t.Fatal("the field changed more than the container list")
	}
}
