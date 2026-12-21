package controllers

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	istiosecurityv1 "istio.io/client-go/pkg/apis/security/v1"
)

// mergedAPExists reports whether the merged policy of group key on Gateway gw/gwNS exists.
func mergedAPExists(t *testing.T, c client.Client, gwNS, gw, key string) bool {
	t.Helper()
	err := c.Get(context.Background(), client.ObjectKey{Namespace: gwNS, Name: mergedName(gw, key)}, &istiosecurityv1.AuthorizationPolicy{})
	if apierrors.IsNotFound(err) {
		return false
	}
	require.NoError(t, err)
	return true
}

// TestLastMemberKeyChangeCleansOldGroup verifies that the last member of a merge group that
// changes its key takes the old merged AP with it at once. Before, the orphaned-merged cleanup
// ran only for routes without a key, so the old AP kept its old CIDRs until a restart.
func TestLastMemberKeyChangeCleansOldGroup(t *testing.T) {
	ctx := context.Background()
	route := mergeRoute("member", "ns", "old-key")
	c := fake.NewClientBuilder().WithScheme(extendedScheme).
		WithObjects(allowlist("ns"), route, newIstioGatewayClass("istio"), newTestGateway("my-gw", "gw-ns", "istio")).Build()
	r := newHTTPRouteReconciler(t, c, extendedScheme)
	reconcileMergeRoute(t, r, "ns", "member")
	require.True(t, mergedAPExists(t, c, "gw-ns", "my-gw", "old-key"), "precondition: the group's merged AP")

	route.Annotations["ipam.adevinta.com/merge"] = "new-key"
	require.NoError(t, c.Update(ctx, route))
	reconcileMergeRoute(t, r, "ns", "member")

	assert.False(t, mergedAPExists(t, c, "gw-ns", "my-gw", "old-key"), "the old group's merged AP")
	assert.True(t, mergedAPExists(t, c, "gw-ns", "my-gw", "new-key"), "the new group's merged AP")
}

// TestLastMemberGatewayMoveCleansOldGroup verifies the same for the last member moving to another
// Gateway: the old Gateway's merged AP goes at once, the new one is written.
func TestLastMemberGatewayMoveCleansOldGroup(t *testing.T) {
	ctx := context.Background()
	route := mergeRoute("member", "ns", "shop")
	gwNS := gatewayApiv1.Namespace("gw-ns")
	route.Spec.ParentRefs = []gatewayApiv1.ParentReference{{Name: "gw-old", Namespace: &gwNS}}
	otherGW := newTestGateway("gw-new", "gw-ns", "istio")
	c := fake.NewClientBuilder().WithScheme(extendedScheme).
		WithObjects(allowlist("ns"), route, newIstioGatewayClass("istio"),
			newTestGateway("gw-old", "gw-ns", "istio"), otherGW).Build()
	r := newHTTPRouteReconciler(t, c, extendedScheme)
	reconcileMergeRoute(t, r, "ns", "member")
	require.True(t, mergedAPExists(t, c, "gw-ns", "gw-old", "shop"), "precondition: the old Gateway's merged AP")

	route.Spec.ParentRefs = []gatewayApiv1.ParentReference{{Name: "gw-new", Namespace: &gwNS}}
	require.NoError(t, c.Update(ctx, route))
	reconcileMergeRoute(t, r, "ns", "member")

	assert.False(t, mergedAPExists(t, c, "gw-ns", "gw-old", "shop"), "the old Gateway's merged AP")
	assert.True(t, mergedAPExists(t, c, "gw-ns", "gw-new", "shop"), "the new Gateway's merged AP")
}

// TestLeavingMemberKeepsGroupWithSiblings verifies that a member leaving a group that still has
// another member keeps the group's merged AP: the cleanup deletes only groups with no member left.
func TestLeavingMemberKeepsGroupWithSiblings(t *testing.T) {
	ctx := context.Background()
	leaving, staying := mergeRoute("leaving", "ns", "shop"), mergeRoute("staying", "ns", "shop")
	c := fake.NewClientBuilder().WithScheme(extendedScheme).
		WithObjects(allowlist("ns"), leaving, staying, newIstioGatewayClass("istio"), newTestGateway("my-gw", "gw-ns", "istio")).Build()
	r := newHTTPRouteReconciler(t, c, extendedScheme)
	reconcileMergeRoute(t, r, "ns", "leaving")
	reconcileMergeRoute(t, r, "ns", "staying")
	require.True(t, mergedAPExists(t, c, "gw-ns", "my-gw", "shop"), "precondition: the group's merged AP")

	delete(leaving.Annotations, "ipam.adevinta.com/merge")
	require.NoError(t, c.Update(ctx, leaving))
	reconcileMergeRoute(t, r, "ns", "leaving")

	assert.True(t, mergedAPExists(t, c, "gw-ns", "my-gw", "shop"), "the group still has a member")
}
