package writers

import (
	"context"

	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"
)

const IstioControllerName = "istio.io/gateway-controller"

// AllowlistNotAppliedReason is the reason of the Warning Event on an object that has an allowlist
// annotation but gets no policy or Middleware, e.g. a Gateway class the controller can't write
// for. Without it, only the controller log would say so, and the object could be open to every
// client while its owner thinks it is allowlisted.
const AllowlistNotAppliedReason = "AllowlistNotApplied"

// Permission represents a single Kubernetes RBAC permission required by a writer.
type Permission struct {
	Group       string
	Resource    string
	Subresource string // e.g. "status"; empty for the resource itself
	Namespace   string // the namespace it is needed in; empty for all namespaces
	Verb        string
}

// Permissions returns one Permission per verb on the given resource.
func Permissions(group, resource string, verbs ...string) []Permission {
	perms := make([]Permission, 0, len(verbs))
	for _, v := range verbs {
		perms = append(perms, Permission{Group: group, Resource: resource, Verb: v})
	}
	return perms
}

// PermissionProvider is an optional interface a writer can implement to declare
// the RBAC permissions it needs. checkRBAC in main.go uses this for preflight checks.
type PermissionProvider interface {
	RequiredPermissions() []Permission
}

// L4PolicyWriter creates gateway-level (L4) allow policies.
type L4PolicyWriter interface {
	Apply(ctx context.Context, scheme *runtime.Scheme, gateway *gatewayApiv1.Gateway, ips []string) error
	Delete(ctx context.Context, gateway *gatewayApiv1.Gateway) error
}

// L4PolicyReader is an optional extension of L4PolicyWriter: HasPolicy reports whether the
// Gateway has a policy this writer wrote. A Gateway whose allowlist is too large keeps that one;
// without one it gets a deny-all policy.
type L4PolicyReader interface {
	HasPolicy(ctx context.Context, gateway *gatewayApiv1.Gateway) (bool, error)
}

// L7PolicyWriter creates route-level (L7) allow policies.
type L7PolicyWriter interface {
	Apply(ctx context.Context, scheme *runtime.Scheme, route *gatewayApiv1.HTTPRoute, gateway *gatewayApiv1.Gateway, ips, hosts, paths []string) error
	ListManaged(ctx context.Context, managedBy string) ([]client.Object, error)
	// ListForRoute returns the policies of one route, selected by their owner labels. A list from the
	// cache is a copy of every object in it: the stale cleanup of each reconcile used ListManaged,
	// copying every policy of the cluster to keep a few.
	ListForRoute(ctx context.Context, managedBy, routeNamespace, routeName string) ([]client.Object, error)
	IsOrphaned(obj client.Object, allRoutes []gatewayApiv1.HTTPRoute) bool
	Delete(ctx context.Context, obj client.Object) error
	// DeleteForRoute deletes all policies owned by the given route, identified by owner labels.
	// Called when the allowlist annotation is removed so that existing APs are cleaned up
	// immediately rather than waiting for the next startup cleanup.
	DeleteForRoute(ctx context.Context, managedBy, routeNamespace, routeName string) error
}

// MergeableL7PolicyWriter is an optional extension of L7PolicyWriter for writers that support
// merging IPs and hosts from multiple HTTPRoutes into a single shared policy identified by a merge key.
// Writers that don't support this concept simply don't implement this interface.
type MergeableL7PolicyWriter interface {
	L7PolicyWriter
	ApplyMerged(ctx context.Context, gateway *gatewayApiv1.Gateway, siblings []*gatewayApiv1.HTTPRoute, mergeKey string) error
	// DeleteMerged removes the gateway's merged policy for the given merge key. Called when a
	// confirmed-empty sibling list means the merge group no longer exists there. A policy with that
	// name serving another Gateway of the namespace is left alone.
	DeleteMerged(ctx context.Context, gateway *gatewayApiv1.Gateway, mergeKey string) error
	// ListMerged returns the merged policies that can serve gateway: those in its namespace. It runs
	// on each reconcile of a route without a merge key, so it must not list every managed policy.
	ListMerged(ctx context.Context, managedBy string, gateway *gatewayApiv1.Gateway) ([]client.Object, error)
	// ListAllMerged returns every merged policy of the writer, on all Gateways. It runs on each
	// reconcile with an allowlist annotation, so it lists from the cache, by labels.
	ListAllMerged(ctx context.Context, managedBy string) ([]client.Object, error)
	// MergedTargetGateway returns the Gateway that the merged policy obj targets, ok false when it
	// has no Gateway target.
	MergedTargetGateway(obj client.Object) (gwNamespace, gwName string, ok bool)
	// ServesGateway reports whether obj, a merged policy from ListMerged, is the one of gateway.
	ServesGateway(obj client.Object, gateway *gatewayApiv1.Gateway) bool
}

// CIDRsPerRuleWriter is an optional interface for L7 writers that write one policy per HTTPRoute
// rule, each with the route's whole CIDR list (Istio). The controller limits rules × CIDRs for
// them, so that one route can't put many copies of a large list into the cluster and the cache.
type CIDRsPerRuleWriter interface {
	CopiesCIDRsPerRule()
}

// RoutePolicyForGatewayChecker is an optional interface for writers whose per-route policies target
// one Gateway each (Istio). The rules × CIDRs limit uses it to judge per Gateway: a Gateway the
// route already has policies for keeps their last CIDRs, while a Gateway it is newly attached to
// gets the deny-all address, as a new route would. Without it, any policy of the route counts.
type RoutePolicyForGatewayChecker interface {
	L7PolicyWriter
	HasRoutePolicyForGateway(ctx context.Context, managedBy string, route *gatewayApiv1.HTTPRoute, gateway *gatewayApiv1.Gateway) (bool, error)
}

// RulePolicyNamer is implemented by writers that name a rule's policy after its paths, such as
// Istio. Two rules of one route, or one rule on two parentRefs to the same Gateway, can get the
// same name, and two writes of one name would each trigger the next reconcile of the route, which
// writes the other one back: the route would keep writing forever. The reconcile therefore asks
// for the name, groups by it, and writes each name once, with the union of the group's paths and
// hosts — which allows exactly what the separate policies did, since the rules share the route's
// CIDRs and the layer ORs the to clauses.
type RulePolicyNamer interface {
	L7PolicyWriter
	RulePolicyName(route *gatewayApiv1.HTTPRoute, gateway *gatewayApiv1.Gateway, paths []string) string
}

// PathTranslator is an optional interface a writer can implement to control how HTTPRoute path
// matches are translated into the enforcement-layer path strings passed to Apply.
// Writers that don't implement this receive raw path values from match.Path.Value.
type PathTranslator interface {
	TranslatePaths(matches []gatewayApiv1.HTTPRouteMatch) []string
}

// L4WriterRegistry maps GatewayClass controllerName to an L4PolicyWriter.
type L4WriterRegistry map[string]L4PolicyWriter

// L7WriterRegistry maps GatewayClass controllerName to an L7PolicyWriter.
type L7WriterRegistry map[string]L7PolicyWriter
