package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers/writers"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/resolvers"
)

var allFeatures = rbacFeatures{ingress: true, gateway: true, networkPolicy: true, service: true, httpRoute: true, httpHeaders: true, leaderElection: true}

// allWriters is every writer, as registered when both Istio and Traefik are installed.
func allWriters() (writers.L4WriterRegistry, writers.L7WriterRegistry) {
	resolver := resolvers.CidrResolver{AnnotationPrefix: resolvers.DefaultPrefix}
	return writers.L4WriterRegistry{writers.IstioControllerName: writers.NewIstioL4Writer(nil, "ingress-allowlisting-controller", "ipam.adevinta.com")},
		writers.L7WriterRegistry{
			writers.IstioControllerName:   writers.NewIstioL7Writer(nil, "test", resolver),
			writers.TraefikControllerName: writers.NewTraefikL7Writer(nil, "test", resolver),
		}
}

// roleRules are the rules of the ClusterRoles (valid everywhere) and Roles (per namespace) of a
// YAML stream. The user roles (see isUserRole) are not the controller's: they are kept apart, by
// name.
type roleRules struct {
	cluster    []rbacv1.PolicyRule
	namespaced map[string][]rbacv1.PolicyRule
	users      map[string]rbacv1.ClusterRole
}

func parseRoles(t *testing.T, stream []byte) roleRules {
	t.Helper()
	decoder := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(stream), 4096)
	rr := roleRules{namespaced: map[string][]rbacv1.PolicyRule{}, users: map[string]rbacv1.ClusterRole{}}
	for {
		var role rbacv1.ClusterRole // a Role has the same fields
		err := decoder.Decode(&role)
		if errors.Is(err, io.EOF) {
			return rr
		}
		require.NoError(t, err)
		switch {
		case role.Kind == "ClusterRole" && isUserRole(role):
			rr.users[role.Name] = role
		case role.Kind == "ClusterRole":
			rr.cluster = append(rr.cluster, role.Rules...)
		case role.Kind == "Role":
			rr.namespaced[role.Namespace] = append(rr.namespaced[role.Namespace], role.Rules...)
		}
	}
}

// granted reports whether a ClusterRole grants p, or, for a permission needed in one namespace, a
// Role in that namespace.
func granted(rr roleRules, p writers.Permission) bool {
	resource := p.Resource
	if p.Subresource != "" {
		resource += "/" + p.Subresource
	}
	rules := rr.cluster
	if p.Namespace != "" {
		rules = append(slices.Clone(rules), rr.namespaced[p.Namespace]...)
	}
	for _, r := range rules {
		if (slices.Contains(r.APIGroups, p.Group) || slices.Contains(r.APIGroups, "*")) &&
			(slices.Contains(r.Resources, resource) || slices.Contains(r.Resources, "*")) &&
			(slices.Contains(r.Verbs, p.Verb) || slices.Contains(r.Verbs, "*")) {
			return true
		}
	}
	return false
}

func assertAllGranted(t *testing.T, rules roleRules) {
	t.Helper()
	l4, l7 := allWriters()
	for _, p := range requiredPermissions(allFeatures, l4, l7) {
		assert.True(t, granted(rules, p), "not granted: %+v", p)
	}
}

// TestRequiredPermissionsGrantedByGeneratedRole verifies that the role generated from the
// kubebuilder markers (config/rbac/role.yaml, the reference for the chart's ClusterRole) grants
// everything the preflight checks.
func TestRequiredPermissionsGrantedByGeneratedRole(t *testing.T) {
	role, err := os.ReadFile("../../config/rbac/role.yaml")
	require.NoError(t, err)
	assertAllGranted(t, parseRoles(t, role))
}

// TestRequiredPermissionsGrantedByChart verifies that the chart's ClusterRole and Roles, with every
// feature on, grant everything the preflight checks, the leader election lease and Events in the
// release namespace.
func TestRequiredPermissionsGrantedByChart(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed")
	}
	const ns = "iac-test"
	out, err := exec.Command("helm", "template", "test", "../../helm-chart/ingress-allowlisting-controller", "--namespace", ns,
		"--set", "ingress.enabled=true,gateway.enabled=true,httproute.enabled=true,networkpolicy.enabled=true,service.enabled=true,httpHeadersEnabled=true,cidrSource.allowlist={https://a.example.com},leaderElection.enabled=true").Output()
	require.NoError(t, err)

	rules := parseRoles(t, out)
	l4, l7 := allWriters()
	features := allFeatures
	features.leaderElectionNamespace = ns
	features.headersNamespace = ns
	for _, p := range requiredPermissions(features, l4, l7) {
		assert.True(t, granted(rules, p), "not granted by the chart: %+v", p)
	}
	for _, r := range rules.cluster {
		assert.NotContains(t, r.Resources, "leases", "leases are granted per namespace, not cluster-wide")
		assert.NotContains(t, r.Resources, "secrets", "Secrets are granted in the headers namespace only")
		assert.NotContains(t, r.Resources, "configmaps", "ConfigMaps are granted in the headers namespace only")
	}
}

// TestChartHeadersFromPermissions verifies where the chart lets the controller read Secrets and
// ConfigMaps for headersFrom: by default only in the ClusterCIDRs headers namespace (a Role, the
// release namespace unless clusterCIDRsHeadersNamespace is set), and in every namespace (the
// ClusterRole) only with namespacedCIDRsHeadersEnabled.
func TestChartHeadersFromPermissions(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed")
	}
	l4, l7 := allWriters()
	render := func(t *testing.T, set string) roleRules {
		t.Helper()
		out, err := exec.Command("helm", "template", "test", "../../helm-chart/ingress-allowlisting-controller", "--namespace", "iac-test",
			"--set", "httpHeadersEnabled=true,cidrSource.allowlist={https://a.example.com}"+set).Output()
		require.NoError(t, err)
		return parseRoles(t, out)
	}
	secretsIn := func(ns string) writers.Permission {
		return writers.Permission{Resource: "secrets", Verb: "list", Namespace: ns}
	}
	clusterWide := writers.Permission{Resource: "secrets", Verb: "list"}

	t.Run("default: the release namespace", func(t *testing.T) {
		rules := render(t, "")
		assert.True(t, granted(rules, secretsIn("iac-test")))
		assert.False(t, granted(rules, secretsIn("team-a")), "not in a tenant's namespace")
		assert.False(t, granted(rules, clusterWide))
	})
	t.Run("clusterCIDRsHeadersNamespace", func(t *testing.T) {
		rules := render(t, ",clusterCIDRsHeadersNamespace=feeds")
		assert.True(t, granted(rules, secretsIn("feeds")))
		assert.False(t, granted(rules, secretsIn("iac-test")))
	})
	t.Run("namespacedCIDRsHeadersEnabled: every namespace", func(t *testing.T) {
		rules := render(t, ",namespacedCIDRsHeadersEnabled=true")
		assert.True(t, granted(rules, clusterWide))
		assert.Empty(t, rules.namespaced["iac-test"], "no Role needed")
		for _, p := range requiredPermissions(allFeatures, l4, l7) {
			if p.Resource == "secrets" || p.Resource == "configmaps" {
				assert.True(t, granted(rules, p), "%+v", p)
			}
		}
	})
}

// TestHeadersFromPermissionsAreNamespaced verifies that the preflight checks Secrets and
// ConfigMaps in the headers namespace only, and cluster-wide only when namespaced CIDRs may use
// headersFrom too.
func TestHeadersFromPermissionsAreNamespaced(t *testing.T) {
	l4, l7 := allWriters()
	features := allFeatures
	features.headersNamespace = "iac"
	var perms []writers.Permission
	for _, p := range requiredPermissions(features, l4, l7) {
		if p.Resource == "secrets" || p.Resource == "configmaps" {
			perms = append(perms, p)
		}
	}
	require.Len(t, perms, 6)
	for _, p := range perms {
		assert.Equal(t, "iac", p.Namespace, "%+v", p)
	}
}

// isAggregated reports whether a ClusterRole is aggregated into a default role (edit, view, ...).
// isUserRole reports whether role is one of the chart's roles for users: aggregated into the
// default roles (edit, view, ...), or the ClusterCIDRs viewer, which is bound explicitly.
func isUserRole(role rbacv1.ClusterRole) bool {
	return isAggregated(role) || strings.HasSuffix(role.Name, "-clustercidrs-viewer")
}

func isAggregated(role rbacv1.ClusterRole) bool {
	for label := range role.Labels {
		if strings.HasPrefix(label, "rbac.authorization.k8s.io/aggregate-to-") {
			return true
		}
	}
	return false
}

// TestChartAggregatesOnlyCIDRsIntoDefaultRoles verifies that, with every feature on, the chart
// gives the holders of edit/admin only the CIDRs of their namespace and view only read access to
// them: none of the controller's own permissions (AuthorizationPolicies, Middlewares, CIDRs status,
// ClusterCIDRs, Secrets). Reading ClusterCIDRs is a separate role, not aggregated.
func TestChartAggregatesOnlyCIDRsIntoDefaultRoles(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed")
	}
	out, err := exec.Command("helm", "template", "test", "../../helm-chart/ingress-allowlisting-controller",
		"--set", "ingress.enabled=true,gateway.enabled=true,httproute.enabled=true,networkpolicy.enabled=true,service.enabled=true,httpHeadersEnabled=true,cidrSource.allowlist={https://a.example.com},leaderElection.enabled=true").Output()
	require.NoError(t, err)

	users := parseRoles(t, out).users
	require.ElementsMatch(t, []string{"test-cidrs-editor", "test-cidrs-viewer", "test-clustercidrs-viewer"}, slices.Collect(maps.Keys(users)),
		"only the user roles are aggregated, not the controller's")

	editor := users["test-cidrs-editor"]
	assert.Equal(t, map[string]string{
		"rbac.authorization.k8s.io/aggregate-to-admin": "true",
		"rbac.authorization.k8s.io/aggregate-to-edit":  "true",
	}, editor.Labels)
	assert.Equal(t, []rbacv1.PolicyRule{{
		APIGroups: []string{"ipam.adevinta.com"},
		Resources: []string{"cidrs"},
		Verbs:     []string{"get", "list", "watch", "create", "update", "patch", "delete"},
	}}, editor.Rules)

	viewer := users["test-cidrs-viewer"]
	assert.Equal(t, map[string]string{"rbac.authorization.k8s.io/aggregate-to-view": "true"}, viewer.Labels)
	assert.Equal(t, []rbacv1.PolicyRule{{
		APIGroups: []string{"ipam.adevinta.com"},
		Resources: []string{"cidrs", "cidrs/status"},
		Verbs:     []string{"get", "list", "watch"},
	}}, viewer.Rules)

	// The admins' ClusterCIDRs: view bound cluster-wide must not show them to every reader.
	clusterViewer := users["test-clustercidrs-viewer"]
	assert.False(t, isAggregated(clusterViewer), "not aggregated, bound explicitly")
	assert.Equal(t, []rbacv1.PolicyRule{{
		APIGroups: []string{"ipam.adevinta.com"},
		Resources: []string{"clustercidrs", "clustercidrs/status"},
		Verbs:     []string{"get", "list", "watch"},
	}}, clusterViewer.Rules)
}

// TestRequiredPermissionsFollowFeatures verifies that disabled features add no permissions, and
// that watched resources need list and watch, not only get.
func TestRequiredPermissionsFollowFeatures(t *testing.T) {
	l4, l7 := allWriters()
	none := requiredPermissions(rbacFeatures{}, l4, l7)
	for _, p := range none {
		assert.NotContains(t, []string{"ingresses", "services", "networkpolicies", "httproutes", "gateways", "secrets", "leases", "authorizationpolicies", "middlewares"}, p.Resource, "%+v needs its feature", p)
	}

	all := requiredPermissions(allFeatures, l4, l7)
	for _, verb := range []string{"get", "list", "watch"} {
		assert.Contains(t, all, writers.Permission{Group: "networking.k8s.io", Resource: "ingresses", Verb: verb})
		assert.Contains(t, all, writers.Permission{Group: "ipam.adevinta.com", Resource: "cidrs", Verb: verb})
	}
	for _, verb := range []string{"get", "list"} {
		assert.Contains(t, all, writers.Permission{Group: "networking.k8s.io", Resource: "ingressclasses", Verb: verb}, "the Ingress class, read per reconcile")
	}
	assert.Contains(t, all, writers.Permission{Group: "ipam.adevinta.com", Resource: "cidrs", Subresource: "status", Verb: "update"})
	assert.Contains(t, all, writers.Permission{Group: "gateway.networking.k8s.io", Resource: "httproutes", Verb: "patch"}, "the Traefik writer patches routes")
}

// grantedBeyond lists the group/resource/verb combinations the rules grant but the preflight never
// checks, so the code never uses them. Namespaces are not compared here: that the lease is granted
// per namespace is tested separately.
func grantedBeyond(rules []rbacv1.PolicyRule, required []writers.Permission) []string {
	need := map[string]bool{}
	for _, p := range required {
		resource := p.Resource
		if p.Subresource != "" {
			resource += "/" + p.Subresource
		}
		need[p.Group+" "+resource+" "+p.Verb] = true
	}
	var extra []string
	for _, r := range rules {
		for _, g := range r.APIGroups {
			for _, res := range r.Resources {
				for _, v := range r.Verbs {
					if !need[g+" "+res+" "+v] {
						extra = append(extra, g+" "+res+" "+v)
					}
				}
			}
		}
	}
	return extra
}

// TestRBACGrantsNothingBeyondWhatIsUsed verifies, the other way round from the tests above, that
// the chart's controller roles and the role generated from the kubebuilder markers grant nothing
// the controller doesn't use: least privilege, and no "just in case" rule creeping back in.
func TestRBACGrantsNothingBeyondWhatIsUsed(t *testing.T) {
	l4, l7 := allWriters()
	features := allFeatures
	features.leaderElectionNamespace = "iac-test"
	features.headersNamespace = "iac-test"
	required := requiredPermissions(features, l4, l7)

	t.Run("generated role", func(t *testing.T) {
		role, err := os.ReadFile("../../config/rbac/role.yaml")
		require.NoError(t, err)
		assert.Empty(t, grantedBeyond(parseRoles(t, role).cluster, required))
	})

	t.Run("chart", func(t *testing.T) {
		if _, err := exec.LookPath("helm"); err != nil {
			t.Skip("helm not installed")
		}
		out, err := exec.Command("helm", "template", "test", "../../helm-chart/ingress-allowlisting-controller", "--namespace", "iac-test",
			"--set", "ingress.enabled=true,gateway.enabled=true,httproute.enabled=true,networkpolicy.enabled=true,service.enabled=true,httpHeadersEnabled=true,cidrSource.allowlist={https://a.example.com},leaderElection.enabled=true").Output()
		require.NoError(t, err)
		rules := parseRoles(t, out)
		all := slices.Clone(rules.cluster)
		for _, namespaced := range rules.namespaced {
			all = append(all, namespaced...)
		}
		assert.Empty(t, grantedBeyond(all, required))
	})
}

// TestChartTraefikPermissionsOptional verifies the httproute.traefik value: with it on (the
// default) the chart grants the Traefik writer's two extra permissions, patch on every HTTPRoute
// and write on traefik.io Middlewares; with it off, neither is granted, the shared read
// permissions stay, and the controller gets --traefik-writer-enabled=false, so its preflight
// doesn't ask for what the chart no longer grants.
func TestChartTraefikPermissionsOptional(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed")
	}
	render := func(set string) (string, []rbacv1.PolicyRule) {
		out, err := exec.Command("helm", "template", "test", "../../helm-chart/ingress-allowlisting-controller", "--namespace", "iac-test",
			"--set", set).Output()
		require.NoError(t, err)
		return string(out), parseRoles(t, out).cluster
	}

	for _, tc := range []struct {
		name, set string
		traefik   bool
	}{
		{"on", "httproute.enabled=true,httproute.traefik=true", true},
		{"off", "httproute.enabled=true,httproute.traefik=false", false},
		{"the default", "httproute.enabled=true", true}, // on, so Traefik users don't break on upgrade
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, rules := render(tc.set)

			patch, middlewares, routesRead, istio := false, false, false, false
			for _, r := range rules {
				if slices.Contains(r.Resources, "httproutes") {
					routesRead = routesRead || slices.Contains(r.Verbs, "get")
					patch = patch || slices.Contains(r.Verbs, "patch")
				}
				if slices.Contains(r.Resources, "middlewares") {
					middlewares = true
				}
				if slices.Contains(r.Resources, "authorizationpolicies") {
					istio = istio || slices.Contains(r.Verbs, "get")
				}
			}
			assert.True(t, routesRead, "both writers read HTTPRoutes")
			assert.True(t, istio, "the Istio writer's permissions stay")
			assert.Equal(t, tc.traefik, patch, "patch on httproutes, the Traefik filter's")
			assert.Equal(t, tc.traefik, middlewares, "the Traefik Middlewares")
			assert.Equal(t, !tc.traefik, strings.Contains(out, `"--traefik-writer-enabled=false"`),
				"the controller leaves the Traefik writer out exactly when the chart doesn't grant its permissions")
			assert.NotContains(t, out, "--istio-writer-enabled", "the Istio writer stays on by default")
		})
	}
}

// TestChartIstioWriterOptional verifies that httproute.istio=false passes --istio-writer-enabled=false,
// and only with HTTPRoute support.
func TestChartIstioWriterOptional(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed")
	}
	render := func(set string) (string, []rbacv1.PolicyRule) {
		out, err := exec.Command("helm", "template", "test", "../../helm-chart/ingress-allowlisting-controller", "--namespace", "iac-test",
			"--set", set).Output()
		require.NoError(t, err)
		return string(out), parseRoles(t, out).cluster
	}
	on, _ := render("httproute.enabled=true")
	off, _ := render("httproute.enabled=true,httproute.istio=false")
	assert.NotContains(t, on, "--istio-writer-enabled")
	assert.Contains(t, off, `"--istio-writer-enabled=false"`)

	disabled, _ := render("httproute.enabled=false,httproute.istio=false")
	assert.NotContains(t, disabled, "--istio-writer-enabled", "no HTTPRoute flags without HTTPRoute support")
}

// TestWriterFlagsLeaveWritersOut verifies that --istio-writer-enabled and --traefik-writer-enabled
// each leave only their own HTTPRoute writer out, even with the CRDs installed, and that the
// preflight then doesn't ask for that writer's permissions: the controller starts with the chart's
// httproute.istio=false or httproute.traefik=false.
func TestWriterFlagsLeaveWritersOut(t *testing.T) {
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(schema.GroupVersionKind{Group: "traefik.io", Version: "v1alpha1", Kind: "Middleware"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "security.istio.io", Version: "v1", Kind: "AuthorizationPolicy"}, meta.RESTScopeNamespace)
	resolver := resolvers.CidrResolver{AnnotationPrefix: "ipam.adevinta.com"}
	isAP := func(p writers.Permission) bool { return p.Resource == "authorizationpolicies" }
	isMiddleware := func(p writers.Permission) bool { return p.Resource == "middlewares" }

	for _, istio := range []bool{true, false} {
		for _, traefik := range []bool{true, false} {
			l4, l7 := controllers.BuildWriterRegistries(nil, mapper, "preflight", resolver, istio, traefik)
			_, hasIstio := l7[writers.IstioControllerName]
			_, hasTraefik := l7[writers.TraefikControllerName]
			_, hasIstioGateway := l4[writers.IstioControllerName]
			assert.Equal(t, istio, hasIstio, "istio=%v traefik=%v: the Istio HTTPRoute writer follows its flag", istio, traefik)
			assert.Equal(t, traefik, hasTraefik, "istio=%v traefik=%v: the Traefik writer follows its flag", istio, traefik)
			assert.True(t, hasIstioGateway, "istio=%v traefik=%v: the Istio Gateway writer follows --gateway-support-enabled only", istio, traefik)

			perms := requiredPermissions(rbacFeatures{httpRoute: true}, l4, l7)
			assert.Equal(t, istio, slices.ContainsFunc(perms, isAP), "istio=%v traefik=%v: AuthorizationPolicies", istio, traefik)
			assert.Equal(t, traefik, slices.Contains(perms, writers.Permission{Group: "gateway.networking.k8s.io", Resource: "httproutes", Verb: "patch"}), "istio=%v traefik=%v: patch on httproutes", istio, traefik)
			assert.Equal(t, traefik, slices.ContainsFunc(perms, isMiddleware), "istio=%v traefik=%v: Middlewares", istio, traefik)

			perms = requiredPermissions(rbacFeatures{httpRoute: true, gateway: true}, l4, l7)
			assert.True(t, slices.ContainsFunc(perms, isAP), "istio=%v traefik=%v: the Gateway writer still needs AuthorizationPolicies", istio, traefik)
		}
	}
}

// TestChartWithoutTraefikGrantsWhatThePreflightAsks verifies that httproute.traefik=false doesn't
// stop the controller at startup on a cluster with the Traefik CRDs: the chart then passes
// --traefik-writer-enabled=false, and every permission the preflight asks for without the Traefik
// writer is still granted.
func TestChartWithoutTraefikGrantsWhatThePreflightAsks(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed")
	}
	const ns = "iac-test"
	out, err := exec.Command("helm", "template", "test", "../../helm-chart/ingress-allowlisting-controller", "--namespace", ns,
		"--set", "ingress.enabled=true,gateway.enabled=true,httproute.enabled=true,httproute.traefik=false,networkpolicy.enabled=true,service.enabled=true,httpHeadersEnabled=true,cidrSource.allowlist={https://a.example.com},leaderElection.enabled=true").Output()
	require.NoError(t, err)
	require.Contains(t, string(out), `"--traefik-writer-enabled=false"`)

	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(schema.GroupVersionKind{Group: "traefik.io", Version: "v1alpha1", Kind: "Middleware"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "security.istio.io", Version: "v1", Kind: "AuthorizationPolicy"}, meta.RESTScopeNamespace)
	l4, l7 := controllers.BuildWriterRegistries(nil, mapper, "preflight", resolvers.CidrResolver{AnnotationPrefix: "ipam.adevinta.com"}, true, false)

	rules := parseRoles(t, out)
	features := allFeatures
	features.leaderElectionNamespace = ns
	features.headersNamespace = ns
	for _, p := range requiredPermissions(features, l4, l7) {
		assert.True(t, granted(rules, p), "not granted by the chart with httproute.traefik=false: %+v", p)
	}
}

// TestChartGrantsWhatTheWritersUse verifies, for every combination of gateway.enabled,
// httproute.istio and httproute.traefik on a cluster with both CRDs, that the chart grants every
// permission the preflight then asks for (or the controller wouldn't start), and nothing more: no
// AuthorizationPolicy access with only Traefik routes allowlisted, for example.
func TestChartGrantsWhatTheWritersUse(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed")
	}
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(schema.GroupVersionKind{Group: "traefik.io", Version: "v1alpha1", Kind: "Middleware"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "security.istio.io", Version: "v1", Kind: "AuthorizationPolicy"}, meta.RESTScopeNamespace)
	resolver := resolvers.CidrResolver{AnnotationPrefix: "ipam.adevinta.com"}

	for _, gateway := range []bool{true, false} {
		for _, istio := range []bool{true, false} {
			for _, traefik := range []bool{true, false} {
				t.Run(fmt.Sprintf("gateway=%v istio=%v traefik=%v", gateway, istio, traefik), func(t *testing.T) {
					out, err := exec.Command("helm", "template", "test", "../../helm-chart/ingress-allowlisting-controller", "--namespace", "iac-test",
						"--set", fmt.Sprintf("gateway.enabled=%v,httproute.enabled=true,httproute.istio=%v,httproute.traefik=%v", gateway, istio, traefik)).Output()
					require.NoError(t, err)
					rules := parseRoles(t, out)

					// The writers the controller registers with the flags this render passes.
					l4, l7 := controllers.BuildWriterRegistries(nil, mapper, "preflight", resolver,
						!strings.Contains(string(out), `"--istio-writer-enabled=false"`),
						!strings.Contains(string(out), `"--traefik-writer-enabled=false"`))
					required := requiredPermissions(rbacFeatures{gateway: gateway, httpRoute: true}, l4, l7)
					for _, p := range required {
						assert.True(t, granted(rules, p), "not granted: %+v", p)
					}
					assert.Empty(t, grantedBeyond(rules.cluster, required), "granted but not used")
				})
			}
		}
	}
}
