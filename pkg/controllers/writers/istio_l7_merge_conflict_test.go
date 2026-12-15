package writers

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

// staleCache stands for the informer cache right after another sibling wrote the merged policy: Get
// of an AuthorizationPolicy returns the version it had before. Everything else is read as it is.
type staleCache struct {
	client.Client
	stale *istiosecurityv1.AuthorizationPolicy
	gets  int
}

func (c *staleCache) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if p, ok := obj.(*istiosecurityv1.AuthorizationPolicy); ok && c.stale != nil && key == client.ObjectKeyFromObject(c.stale) {
		c.gets++
		c.stale.DeepCopyInto(p)
		return nil
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

// mergeGroupOfTwo is a merge group of two routes with different CIDR sets on one host: their merged
// policy has two rules.
func mergeGroupOfTwo(t *testing.T) (client.Client, *gatewayApiv1.Gateway, *gatewayApiv1.HTTPRoute, *gatewayApiv1.HTTPRoute) {
	t.Helper()
	cidrA := testCIDRs("allowlist", "ns-a", "1.2.3.4/32")
	cidrB := testCIDRs("allowlist", "ns-b", "5.6.7.8/32")
	a := testRoute("svc-a", "ns-a", "shared.example.com")
	a.Annotations["ipam.adevinta.com/allowlist-group"] = "allowlist"
	b := testRoute("svc-b", "ns-b", "shared.example.com")
	b.Annotations["ipam.adevinta.com/allowlist-group"] = "allowlist"
	gw := testGateway("my-gw", "gw-ns")
	c := fake.NewClientBuilder().WithScheme(istioL7Scheme).WithObjects(cidrA, cidrB, a, b, gw).Build()
	return c, gw, a, b
}

// TestApplyMergedIgnoresTheOrderOfSiblings verifies that the merged policy doesn't depend on the order
// of the siblings. They come from the cache, whose lists are in map order: the same group gave its
// rules in another order on each reconcile, so every sibling wrote the policy again.
func TestApplyMergedIgnoresTheOrderOfSiblings(t *testing.T) {
	c, gw, a, b := mergeGroupOfTwo(t)
	w := newIstioL7Writer(c)
	ctx := context.Background()

	require.NoError(t, w.ApplyMerged(ctx, gw, []*gatewayApiv1.HTTPRoute{a, b}, "shared"))
	first := &istiosecurityv1.AuthorizationPolicy{}
	require.NoError(t, c.Get(ctx, merged("my-gw", "shared"), first))
	require.Len(t, first.Spec.Rules, 2)

	require.NoError(t, w.ApplyMerged(ctx, gw, []*gatewayApiv1.HTTPRoute{b, a}, "shared"))
	second := &istiosecurityv1.AuthorizationPolicy{}
	require.NoError(t, c.Get(ctx, merged("my-gw", "shared"), second))
	assert.Equal(t, first.ResourceVersion, second.ResourceVersion, "the other order writes nothing")
}

// TestApplyMergedAfterAnotherSiblingWroteIt verifies that a sibling writing the merged policy right
// after another one did ends without an error. Its cache still has the replaced version, so the
// update conflicts; the retry reads the policy from the API, finds it already as wanted, and writes
// nothing. Before, all retries read the same stale cache and the reconcile failed.
func TestApplyMergedAfterAnotherSiblingWroteIt(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) (*staleCache, *gatewayApiv1.Gateway, []*gatewayApiv1.HTTPRoute, string) {
		c, gw, a, b := mergeGroupOfTwo(t)
		// The policy before the change: only svc-a.
		require.NoError(t, newIstioL7Writer(c).ApplyMerged(ctx, gw, []*gatewayApiv1.HTTPRoute{a}, "shared"))
		before := &istiosecurityv1.AuthorizationPolicy{}
		require.NoError(t, c.Get(ctx, merged("my-gw", "shared"), before))
		// Another sibling's reconcile writes the new policy, with both.
		require.NoError(t, newIstioL7Writer(c).ApplyMerged(ctx, gw, []*gatewayApiv1.HTTPRoute{a, b}, "shared"))
		latest := &istiosecurityv1.AuthorizationPolicy{}
		require.NoError(t, c.Get(ctx, merged("my-gw", "shared"), latest))
		require.NotEqual(t, before.ResourceVersion, latest.ResourceVersion)
		return &staleCache{Client: c, stale: before}, gw, []*gatewayApiv1.HTTPRoute{b, a}, latest.ResourceVersion
	}

	t.Run("with the API reader", func(t *testing.T) {
		cache, gw, siblings, version := setup(t)
		w := newIstioL7Writer(cache)
		w.SetAPIReader(cache.Client)

		require.NoError(t, w.ApplyMerged(ctx, gw, siblings, "shared"))

		assert.Equal(t, 1, cache.gets, "only the first attempt reads the cache")
		got := &istiosecurityv1.AuthorizationPolicy{}
		require.NoError(t, cache.Client.Get(ctx, merged("my-gw", "shared"), got))
		assert.Equal(t, version, got.ResourceVersion, "already as wanted: nothing is written")
	})

	t.Run("without it, as before", func(t *testing.T) {
		cache, gw, siblings, _ := setup(t)
		w := newIstioL7Writer(cache)

		err := w.ApplyMerged(ctx, gw, siblings, "shared")

		require.Error(t, err)
		assert.True(t, apierrors.IsConflict(err), "every retry read the same stale cache: %v", err)
	})
}
