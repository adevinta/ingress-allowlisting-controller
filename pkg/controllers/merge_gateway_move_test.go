package controllers

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	istiosecurityv1 "istio.io/client-go/pkg/apis/security/v1"
)

// TestLeftMergeGroupOnGatewayMove verifies when a route update counts as leaving its merge group:
// moving a parentRef to another Gateway does, while a sectionName or port change on the same
// Gateway and an added parentRef do not.
func TestLeftMergeGroupOnGatewayMove(t *testing.T) {
	gwNS := gatewayApiv1.Namespace("gw-ns")
	gwOwnNS := gatewayApiv1.Namespace("ns") // the route's own namespace, explicit
	base := func() *gatewayApiv1.HTTPRoute {
		route := mergeRoute("member", "ns", "shop")
		route.Spec.ParentRefs = []gatewayApiv1.ParentReference{{Name: "gw-old", Namespace: &gwNS}}
		return route
	}
	update := func(mutate func(*gatewayApiv1.HTTPRoute)) *gatewayApiv1.HTTPRoute {
		route := base()
		mutate(route)
		return route
	}
	leftMerge := func(old, new *gatewayApiv1.HTTPRoute) (string, bool) {
		return newHTTPRouteReconciler(t, nil, extendedScheme).leftMergeGroup(old, new)
	}

	t.Run("a moved parentRef is a leave", func(t *testing.T) {
		key, left := leftMerge(base(), update(func(r *gatewayApiv1.HTTPRoute) {
			r.Spec.ParentRefs = []gatewayApiv1.ParentReference{{Name: "gw-new", Namespace: &gwNS}}
		}))
		assert.True(t, left)
		assert.Equal(t, "shop", key)
	})

	t.Run("an explicit own-namespace ref is the same Gateway as an implicit one", func(t *testing.T) {
		_, left := leftMerge(
			update(func(r *gatewayApiv1.HTTPRoute) {
				r.Spec.ParentRefs = []gatewayApiv1.ParentReference{{Name: "gw-old"}} // implicit ns
			}),
			update(func(r *gatewayApiv1.HTTPRoute) {
				r.Spec.ParentRefs = []gatewayApiv1.ParentReference{{Name: "gw-old", Namespace: &gwOwnNS}}
			}),
		)
		assert.False(t, left, "same Gateway, only the namespace spelling changed")
	})

	t.Run("a sectionName change on the same Gateway is not a leave", func(t *testing.T) {
		section := gatewayApiv1.SectionName("admin")
		_, left := leftMerge(base(), update(func(r *gatewayApiv1.HTTPRoute) {
			ref := base().Spec.ParentRefs[0]
			ref.SectionName = &section
			r.Spec.ParentRefs = []gatewayApiv1.ParentReference{ref}
		}))
		assert.False(t, left)
	})

	t.Run("an added parentRef is not a leave", func(t *testing.T) {
		_, left := leftMerge(base(), update(func(r *gatewayApiv1.HTTPRoute) {
			r.Spec.ParentRefs = append(r.Spec.ParentRefs, gatewayApiv1.ParentReference{Name: "gw-new", Namespace: &gwNS})
		}))
		assert.False(t, left)
	})

	t.Run("a key change is a leave, as before", func(t *testing.T) {
		key, left := leftMerge(base(), update(func(r *gatewayApiv1.HTTPRoute) {
			r.Annotations["ipam.adevinta.com/merge"] = "other"
		}))
		assert.True(t, left)
		assert.Equal(t, "shop", key, "the key the group is enqueued for is the old one")
	})
}

// TestMergeGatewayMoveRebuildsTheOldPolicy verifies the end to end effect: when a merge-group
// member moves from Gateway gw-old to gw-new, the sibling watch enqueues the member that stays on
// gw-old, and its reconcile rebuilds gw-old's merged policy without the mover. Before, nothing was
// enqueued, and gw-old kept the mover's hostnames and CIDRs until a resync or restart.
func TestMergeGatewayMoveRebuildsTheOldPolicy(t *testing.T) {
	ctx := context.Background()
	gwNS := gatewayApiv1.Namespace("gw-ns")
	mover := mergeRoute("mover", "ns", "shop")
	mover.Spec.ParentRefs = []gatewayApiv1.ParentReference{{Name: "gw-old", Namespace: &gwNS}}
	staying := mergeRoute("staying", "ns", "shop")
	staying.Spec.ParentRefs = []gatewayApiv1.ParentReference{{Name: "gw-old", Namespace: &gwNS}}
	c := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
		allowlist("ns"), mover, staying, newIstioGatewayClass("istio"),
		newTestGateway("gw-old", "gw-ns", "istio"), newTestGateway("gw-new", "gw-ns", "istio"),
	).Build()
	r := newHTTPRouteReconciler(t, c, extendedScheme)

	// Both members reconciled: gw-old's merged policy holds both hostnames.
	reconcileMergeRoute(t, r, "ns", "mover")
	reconcileMergeRoute(t, r, "ns", "staying")
	oldPolicy := &istiosecurityv1.AuthorizationPolicy{}
	require.NoError(t, c.Get(ctx, client.ObjectKey{Namespace: "gw-ns", Name: mergedName("gw-old", "shop")}, oldPolicy))
	oldHosts := oldPolicy.Spec.Rules[0].To[0].Operation.Hosts
	assert.Contains(t, oldHosts, "mover.example.com", "precondition: the mover's hostname")
	assert.Contains(t, oldHosts, "staying.example.com", "precondition: the staying member's hostname")

	// The mover moves to gw-new, and its own reconcile writes gw-new's merged policy.
	before := mover.DeepCopy()
	mover.Spec.ParentRefs = []gatewayApiv1.ParentReference{{Name: "gw-new", Namespace: &gwNS}}
	require.NoError(t, c.Update(ctx, mover))
	reconcileMergeRoute(t, r, "ns", "mover")

	// The sibling watch enqueues the staying member, and only what it enqueues is reconciled.
	requests := enqueued(r, event.UpdateEvent{ObjectOld: before, ObjectNew: mover})
	require.Equal(t, []reconcile.Request{{NamespacedName: client.ObjectKey{Namespace: "ns", Name: "staying"}}}, requests)
	for _, req := range requests {
		reconcileMergeRoute(t, r, req.Namespace, req.Name)
	}

	require.NoError(t, c.Get(ctx, client.ObjectKey{Namespace: "gw-ns", Name: mergedName("gw-old", "shop")}, oldPolicy))
	assert.Equal(t, []string{"staying.example.com"}, oldPolicy.Spec.Rules[0].To[0].Operation.Hosts,
		"gw-old's merged policy no longer allows the mover")
	require.NoError(t, c.Get(ctx, client.ObjectKey{Namespace: "gw-ns", Name: mergedName("gw-new", "shop")}, oldPolicy))
	assert.Equal(t, []string{"mover.example.com"}, oldPolicy.Spec.Rules[0].To[0].Operation.Hosts,
		"gw-new's merged policy holds the mover")
}
