//go:build functional

// Package functional runs the controller's main use cases against a REAL cluster: the current kube
// context, with the controller already installed. It is local-only — excluded from `go test ./...`
// by the build tag and skipped in CI — and a dry run unless CONFIRM names the current context.
// See docs/functional-tests.md.
package functional

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers"
)

func TestFunctional(t *testing.T) {
	if os.Getenv("CI") != "" || os.Getenv("GITHUB_ACTIONS") != "" {
		t.Skip("functional tests run against a real cluster and are local-only; skipped in CI")
	}
	ctx := context.Background()

	cluster, err := loadClusterTarget()
	if err != nil {
		t.Fatal(err)
	}
	scheme, err := controllers.Scheme()
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.New(cluster.Config, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("connecting to %s: %v", cluster.Server, err)
	}

	p := buildPlan(ctx, c, cluster)
	p.print(os.Stdout)

	switch confirm := os.Getenv("CONFIRM"); {
	case confirm == "":
		t.Skipf("dry run, nothing was created. To run against this cluster: make functional CONFIRM=%s", cluster.Context)
	case confirm != cluster.Context:
		t.Fatalf("CONFIRM=%q does not match the current context %q; nothing was created", confirm, cluster.Context)
	}
	if b := p.blockers(); len(b) > 0 {
		t.Fatalf("cannot run: %s", strings.Join(b, "; "))
	}

	createNamespace(t, ctx, c, p.Run, p.Namespace)
	createNamespace(t, ctx, c, p.Run, p.PeerNamespace)
	ns := p.Namespace
	annotation := p.AnnotationPrefix + "/allowlist-group"

	// A CIDRs object that exists only in the peer namespace: objects in the main namespace that
	// reference it by name must not get its CIDRs (see the isolation scenario).
	t.Run("peer-cidrs", func(t *testing.T) {
		spec := ipamv1alpha1.CIDRsSpec{CIDRsSource: ipamv1alpha1.CIDRsSource{CIDRs: []string{sharedCIDR}}}
		if err := createCIDRs(ctx, c, p.PeerNamespace, sharedCIDRsName, spec); err != nil {
			t.Fatalf("creating CIDRs %s/%s: %v", p.PeerNamespace, sharedCIDRsName, err)
		}
		waitUpToDate(t, ctx, c, p.PeerNamespace, sharedCIDRsName)
	})

	var readySources []string
	t.Run("remote-sources", func(t *testing.T) {
		for _, s := range p.Sources {
			if s.Skip != "" {
				continue
			}
			spec := ipamv1alpha1.CIDRsSpec{CIDRsSource: ipamv1alpha1.CIDRsSource{
				Location: ipamv1alpha1.CIDRsLocation{URI: s.uri, Processing: s.processing},
			}}
			if err := createCIDRs(ctx, c, ns, s.name, spec); err != nil {
				t.Fatalf("creating CIDRs %s: %v", s.name, err)
			}
		}
		for _, s := range p.Sources {
			if s.Skip != "" {
				continue
			}
			t.Run(s.name, func(t *testing.T) {
				obj := waitUpToDate(t, ctx, c, ns, s.name)
				if len(obj.Status.CIDRs) == 0 {
					t.Fatalf("status.cidrs is empty")
				}
				if bad := invalidCIDRs(obj.Status.CIDRs); len(bad) > 0 {
					t.Fatalf("status.cidrs contains invalid entries: %v", bad)
				}
				t.Logf("%d CIDRs fetched from %s", len(obj.Status.CIDRs), s.uri)
				readySources = append(readySources, s.name)
			})
		}
	})

	t.Run("conditions", func(t *testing.T) {
		runConditionScenario(t, ctx, c, ns, p.Controller)
	})

	t.Run("processing-limits", func(t *testing.T) {
		runProcessingLimitsScenario(t, ctx, c, ns, p.Controller)
	})

	for _, tg := range p.Targets {
		if tg.Skip != "" {
			continue
		}
		env := scenarioEnv{ctx: ctx, c: c, ns: ns, peerNS: p.PeerNamespace, annotation: annotation, readySources: readySources}
		t.Run(tg.name, func(t *testing.T) {
			runTargetScenarios(t, env, tg.target)
		})
	}
}

const (
	// sharedCIDRsName is a CIDRs object that exists only in the peer namespace.
	sharedCIDRsName = "shared"
	sharedCIDR      = "192.0.2.128/25"
)

// scenarioEnv is what every scenario needs: the client, the main namespace (where objects under
// test live), the peer namespace, the allowlist annotation and the remote sources that are ready.
type scenarioEnv struct {
	ctx          context.Context
	c            client.Client
	ns           string
	peerNS       string
	annotation   string
	readySources []string
}

func exactly(cidrs ...string) func() ([]string, error) {
	return func() ([]string, error) { return cidrs, nil }
}

// runTargetScenarios runs the use cases shared by every resource kind, then the target's own.
func runTargetScenarios(t *testing.T, env scenarioEnv, tg target) {
	ctx, c, ns, annotation, readySources := env.ctx, env.c, env.ns, env.annotation, env.readySources
	observe := func(name string) func() ([]string, error) {
		return func() ([]string, error) { return tg.observe(ctx, c, ns, name) }
	}

	if tg.setup != nil {
		if err := tg.setup(ctx, c, ns); err != nil {
			t.Fatalf("setting up %s: %v", tg.name, err)
		}
	}

	inline := tg.name + "-inline"
	t.Run("inline", func(t *testing.T) {
		// A bare IP must become a /32 and the result must be sorted.
		spec := ipamv1alpha1.CIDRsSpec{CIDRsSource: ipamv1alpha1.CIDRsSource{CIDRs: []string{"203.0.113.0/24", "198.51.100.7"}}}
		if err := createCIDRs(ctx, c, ns, inline, spec); err != nil {
			t.Fatalf("creating CIDRs: %v", err)
		}
		if err := tg.create(ctx, c, ns, inline, map[string]string{annotation: inline}); err != nil {
			t.Fatalf("creating %s: %v", tg.name, err)
		}
		expectAllowlist(t, tg.name+" allowlist from inline CIDRs", observe(inline), exactly("198.51.100.7/32", "203.0.113.0/24"))
	})

	t.Run("update-add", func(t *testing.T) {
		if err := setInlineCIDRs(ctx, c, ns, inline, []string{"203.0.113.0/24", "198.51.100.7", "192.0.2.0/24"}); err != nil {
			t.Fatalf("updating CIDRs: %v", err)
		}
		expectAllowlist(t, "added CIDR to propagate", observe(inline), exactly("192.0.2.0/24", "198.51.100.7/32", "203.0.113.0/24"))
	})

	t.Run("update-remove", func(t *testing.T) {
		if err := setInlineCIDRs(ctx, c, ns, inline, []string{"198.51.100.7", "192.0.2.0/24"}); err != nil {
			t.Fatalf("updating CIDRs: %v", err)
		}
		expectAllowlist(t, "removed CIDR to propagate", observe(inline), exactly("192.0.2.0/24", "198.51.100.7/32"))
	})

	t.Run("remote", func(t *testing.T) {
		if len(readySources) == 0 {
			t.Skip("no remote source is up to date")
		}
		name := tg.name + "-remote"
		if err := tg.create(ctx, c, ns, name, map[string]string{annotation: strings.Join(readySources, ",")}); err != nil {
			t.Fatalf("creating %s: %v", tg.name, err)
		}
		// Feeds change over time, so the expectation is whatever the CIDRs statuses hold right now.
		expectAllowlist(t, tg.name+" allowlist from remote sources "+strings.Join(readySources, ","), observe(name), func() ([]string, error) {
			var statuses [][]string
			for _, s := range readySources {
				obj, err := getCIDRs(ctx, c, ns, s)
				if err != nil {
					return nil, err
				}
				statuses = append(statuses, obj.Status.CIDRs)
			}
			return expectedAllowlist(statuses...), nil
		})
	})

	t.Run("missing-cidrs", func(t *testing.T) {
		name := tg.name + "-missing"
		if err := tg.create(ctx, c, ns, name, map[string]string{annotation: namespaceLabel + "-does-not-exist"}); err != nil {
			t.Fatalf("creating %s: %v", tg.name, err)
		}
		expectAllowlist(t, "deny-all fallback for a missing CIDRs object", observe(name), exactly(denyAll))
	})

	t.Run("isolation", func(t *testing.T) {
		// "shared" exists in the peer namespace only. Annotations resolve in the object's own
		// namespace, so this must be treated as missing: deny-all, never the peer's CIDRs.
		name := tg.name + "-isolation"
		if err := tg.create(ctx, c, ns, name, map[string]string{annotation: sharedCIDRsName}); err != nil {
			t.Fatalf("creating %s: %v", tg.name, err)
		}
		expectAllowlist(t, "CIDRs of namespace "+env.peerNS+" not to be used in "+ns, observe(name), exactly(denyAll))
	})

	t.Run("other-instance", func(t *testing.T) {
		otherInstanceScenario(t, env, tg, inline)
	})

	t.Run("revoke-inline", func(t *testing.T) {
		// Emptying spec.cidrs of an object without a source revokes access: deny-all, not the old
		// list. Last of the shared scenarios: the ones above use this object.
		if err := setInlineCIDRs(ctx, c, ns, inline, nil); err != nil {
			t.Fatalf("emptying CIDRs: %v", err)
		}
		expectAllowlist(t, "emptied inline CIDRs to revoke access", observe(inline), exactly(denyAll))
	})

	if tg.extraScenarios != nil {
		tg.extraScenarios(t, env)
	}
}

func buildPlan(ctx context.Context, c client.Client, cluster clusterTarget) plan {
	run := randomSuffix()
	base := namespaceLabel + "-" + run
	p := plan{Cluster: cluster, Run: run, Namespace: base + "-a", PeerNamespace: base + "-b"}
	p.Controller, p.ControllerErr = detectController(ctx, c)

	gk := schema.GroupKind{Group: ipamv1alpha1.GroupVersion.Group, Kind: "CIDRs"}
	if _, err := c.RESTMapper().RESTMapping(gk); err != nil {
		p.CRDErr = fmt.Errorf("%s CRD not installed: %v", gk, err)
	}

	p.AnnotationPrefix = p.Controller.flag("annotation-prefix", defaultAnnotationPrefix)
	if want := os.Getenv("IAC_ANNOTATION_PREFIX"); want != "" && p.ControllerErr == nil && want != p.AnnotationPrefix {
		p.PrefixErr = fmt.Errorf("IAC_ANNOTATION_PREFIX is %s, but controller %s runs with --annotation-prefix %s", want, p.Controller.Location, p.AnnotationPrefix)
	}
	for _, tg := range targets(discover(ctx, c, p.Controller, p.AnnotationPrefix)) {
		planned := plannedTarget{target: tg}
		switch {
		case tg.unavailable != "":
			planned.Skip = tg.unavailable
		case p.ControllerErr == nil && !p.Controller.enabled(tg.flag, tg.flagDefault):
			planned.Skip = fmt.Sprintf("--%s is off on the controller", tg.flag)
		}
		p.Targets = append(p.Targets, planned)
	}
	for _, s := range remoteSources() {
		planned := plannedSource{remoteSource: s}
		if p.ControllerErr == nil && !p.Controller.allowsOrigin(s.uri) {
			planned.Skip = "not in the controller's --cidr-source-allowlist"
		}
		p.Sources = append(p.Sources, planned)
	}
	return p
}

// createNamespace creates a test namespace, labelled with the run, so that make functional-clean
// IAC_RUN=<run> deletes only this run's namespaces, not those of a run in parallel.
func createNamespace(t *testing.T, ctx context.Context, c client.Client, run, name string) {
	t.Helper()
	ns := &v1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{namespaceLabel: "true", runLabel: run}}}
	if err := c.Create(ctx, ns); err != nil {
		t.Fatalf("creating namespace %s: %v", name, err)
	}
	t.Logf("created namespace %s", name)
	t.Cleanup(func() {
		if os.Getenv("KEEP") != "" {
			t.Logf("KEEP is set: namespace %s was kept; delete it with make functional-clean IAC_RUN=%s", name, run)
			return
		}
		clearWorkloads(t, context.Background(), c, name)
		if err := c.Delete(context.Background(), ns); client.IgnoreNotFound(err) != nil {
			t.Errorf("deleting namespace %s: %v (delete it with make functional-clean IAC_RUN=%s)", name, err, run)
			return
		}
		t.Logf("deleted namespace %s", name)
	})
}

// clearWorkloads deletes the Gateways and Deployments of the namespace and waits for its Pods to
// go, so that the namespace itself can be deleted. The Gateways go first: Istio's gateway
// controller gives each Gateway a proxy Deployment (its Pods are not fiaas ones), and a cluster
// policy such as Kyverno's reject-namespace-deletion-when-pod-exists then refuses to delete the
// namespace while they are still there. It never fails the test: the namespace deletion below
// reports it, and make functional-clean IAC_RUN=<run> is the fallback.
func clearWorkloads(t *testing.T, ctx context.Context, c client.Client, namespace string) {
	t.Helper()
	for _, deleteAll := range []struct {
		kind string
		list client.ObjectList
	}{
		{"Gateway", &gatewayApiv1.GatewayList{}},
		{"Deployment", &appsv1.DeploymentList{}},
	} {
		if err := c.List(ctx, deleteAll.list, client.InNamespace(namespace)); err != nil {
			t.Logf("listing %ss of %s: %v", deleteAll.kind, namespace, err)
			return
		}
		for _, obj := range objectsOf(deleteAll.list) {
			if err := c.Delete(ctx, obj); client.IgnoreNotFound(err) != nil {
				t.Logf("deleting a %s of %s: %v", deleteAll.kind, namespace, err)
				return
			}
		}
	}
	for i := 0; i < 30; i++ {
		var pods v1.PodList
		if err := c.List(ctx, &pods, client.InNamespace(namespace)); err != nil {
			t.Logf("listing Pods of %s: %v", namespace, err)
			return
		}
		if len(pods.Items) == 0 {
			return
		}
		time.Sleep(2 * time.Second)
	}
	t.Logf("Pods of %s are still there after a minute: the namespace deletion may be denied", namespace)
}

// objectsOf returns the items of an ObjectList as Objects, without a copy.
func objectsOf(list client.ObjectList) []client.Object {
	switch items := list.(type) {
	case *gatewayApiv1.GatewayList:
		out := make([]client.Object, len(items.Items))
		for i := range items.Items {
			out[i] = &items.Items[i]
		}
		return out
	case *appsv1.DeploymentList:
		out := make([]client.Object, len(items.Items))
		for i := range items.Items {
			out[i] = &items.Items[i]
		}
		return out
	}
	return nil
}

func randomSuffix() string {
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
