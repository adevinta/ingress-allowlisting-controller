package controllers

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	istiosecurityv1 "istio.io/client-go/pkg/apis/security/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers/writers"
)

// listedPolicies wraps a client and counts the AuthorizationPolicies its lists return: a list from
// the informer cache is a copy of each of them.
type listedPolicies struct {
	client.Client
	returned map[string]int // by namespace
}

func (c *listedPolicies) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	err := c.Client.List(ctx, list, opts...)
	if aps, ok := list.(*istiosecurityv1.AuthorizationPolicyList); ok && err == nil {
		for _, p := range aps.Items {
			c.returned[p.Namespace]++
		}
	}
	return err
}

// TestReconcileListsOnlyThePoliciesItNeeds verifies that a reconcile lists the route's own policies
// for the stale cleanup, and the policies of its Gateway's namespace for the overlap check: not every
// managed policy of the cluster. Each such list copied all of them from the cache, on every
// reconcile of every route: with routes of 16 rules and 50,000 CIDRs, 12 MB per route.
func TestReconcileListsOnlyThePoliciesItNeeds(t *testing.T) {
	ctx := context.Background()
	route := allowlistedRoute("app", "ns", parentRef("gw", ""))
	route.Spec.Rules = []gatewayApiv1.HTTPRouteRule{
		{Matches: []gatewayApiv1.HTTPRouteMatch{pathMatch(gatewayApiv1.PathMatchPathPrefix, "/a")}},
		{Matches: []gatewayApiv1.HTTPRouteMatch{pathMatch(gatewayApiv1.PathMatchPathPrefix, "/b")}},
	}
	base := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
		route, localnet("ns", "10.0.0.0/16"), newTestGateway("gw", "ns", "istio"), newIstioGatewayClass("istio"),
		localnet("elsewhere", "10.1.0.0/16"), newTestGateway("gw", "elsewhere", "istio"),
	).Build()

	// 20 routes with policies on a Gateway of another namespace.
	other := newHTTPRouteReconciler(t, base, extendedScheme)
	for i := 0; i < 20; i++ {
		r := allowlistedRoute(fmt.Sprintf("other-%d", i), "elsewhere", parentRef("gw", ""))
		require.NoError(t, base.Create(ctx, r))
		_, err := other.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(r)})
		require.NoError(t, err)
	}
	require.Len(t, listAPs(t, base, "elsewhere"), 20)

	counting := &listedPolicies{Client: base, returned: map[string]int{}}
	r := newHTTPRouteReconciler(t, counting, extendedScheme)
	r.L7Writers[writers.IstioControllerName] = writers.NewIstioL7Writer(counting, "ingress-allowlisting-controller", r.CidrResolver)
	for i := 0; i < 2; i++ { // the second reconcile finds the route's policies and keeps them
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)})
		require.NoError(t, err)
	}

	assert.Len(t, listAPs(t, base, "ns"), 2, "the route keeps its policy per rule")
	assert.Zero(t, counting.returned["elsewhere"], "no policy of another namespace is copied")
	assert.Positive(t, counting.returned["ns"])
}
