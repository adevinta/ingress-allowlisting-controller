package controllers

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// afterRouteList is an API reader that runs hook once, right after the first HTTPRoute list it
// serves: what happens between the startup cleanup's lists, run by the reconcile workers.
type afterRouteList struct {
	client.Reader
	hook func()
	done bool
}

func (a *afterRouteList) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	err := a.Reader.List(ctx, list, opts...)
	if _, routes := list.(*gatewayApiv1.HTTPRouteList); routes && !a.done {
		a.done = true
		a.hook()
	}
	return err
}

// TestStartupCleanupKeepsAPolicyWrittenMeanwhile verifies that the startup cleanup doesn't delete
// a policy that a reconcile wrote while it ran. A route edited and reconciled between the
// cleanup's lists got a policy the cleanup judged by the route's old state: deleted. A
// cross-namespace policy has no ownerReference, so nothing wrote it again until the route changed.
func TestStartupCleanupKeepsAPolicyWrittenMeanwhile(t *testing.T) {
	ctx := context.Background()
	route := withPathRules(allowlistedRoute("app", "app-ns", parentRef("gw", "gw-ns")), "/a")
	c := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
		localnet("app-ns", "192.0.2.0/24"), route, newIstioGatewayClass("istio"), newTestGateway("gw", "gw-ns", "istio"),
	).WithStatusSubresource(localnet("app-ns")).Build()
	r := newHTTPRouteReconciler(t, c, extendedScheme)
	req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)}

	_, err := r.Reconcile(ctx, req)
	require.NoError(t, err)
	before := listAPs(t, c, "gw-ns")
	require.Len(t, before, 1, "precondition: the route's cross-namespace policy")
	require.Empty(t, before[0].OwnerReferences, "precondition: a cross-namespace policy has no ownerReference")

	// Meanwhile, the route's path changes and a worker reconciles it: a policy of a new name.
	r.APIReader = &afterRouteList{Reader: c, hook: func() {
		edited := &gatewayApiv1.HTTPRoute{}
		require.NoError(t, c.Get(ctx, req.NamespacedName, edited))
		edited.Spec.Rules = nil
		withPathRules(edited, "/b")
		require.NoError(t, c.Update(ctx, edited))
		_, err := r.Reconcile(ctx, req)
		require.NoError(t, err)
	}}
	r.runStartupCleanup(ctx)

	after := listAPs(t, c, "gw-ns")
	if assert.Len(t, after, 1, "the policy written meanwhile is kept") {
		assert.NotEqual(t, before[0].Name, after[0].Name, "it is the new path's policy")
	}
}
