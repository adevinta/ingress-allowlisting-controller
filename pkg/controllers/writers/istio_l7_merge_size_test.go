package writers

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	istiosecurityv1 "istio.io/client-go/pkg/apis/security/v1"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/resolvers"
)

// hostCIDRs returns n distinct /32s in the 10.<first>.0.0/16 range and beyond.
func hostCIDRs(first, n int) []string {
	cidrs := make([]string, n)
	for i := range n {
		cidrs[i] = fmt.Sprintf("10.%d.%d.%d/32", first+i/65536, (i/256)%256, i%256)
	}
	return cidrs
}

// TestApplyMergedRefusesAGroupTooLargeToStore verifies that a merge group whose members have more
// CIDRs in all than one allowlist may have keeps its merged policy as it was, returns
// ErrAllowlistTooLarge (no retry) and gives every member a Warning Event, while a group of the same
// members sharing one CIDR set, or a smaller one, is written.
func TestApplyMergedRefusesAGroupTooLargeToStore(t *testing.T) {
	half := resolvers.MaxAllowlistCIDRs/2 + 1
	cases := map[string]struct {
		a, b    []string
		refused bool
	}{
		"different lists, too many in all": {hostCIDRs(0, half), hostCIDRs(100, half), true},
		"the same list, counted once":      {hostCIDRs(0, half), hostCIDRs(0, half), false},
		"different lists, few enough":      {hostCIDRs(0, half-2), hostCIDRs(100, half-2), false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			routeA := testRoute("svc-a", "ns-a", "svc-a.example.com")
			routeA.Annotations["ipam.adevinta.com/allowlist-group"] = "allowlist"
			routeB := testRoute("svc-b", "ns-b", "svc-b.example.com")
			routeB.Annotations["ipam.adevinta.com/allowlist-group"] = "allowlist"
			gw := testGateway("my-gw", "gw-ns")
			c := fake.NewClientBuilder().WithScheme(istioL7Scheme).
				WithObjects(testCIDRs("allowlist", "ns-a", tc.a...), testCIDRs("allowlist", "ns-b", tc.b...), routeA, routeB, gw).Build()
			recorder := events.NewFakeRecorder(10)
			w := NewIstioL7Writer(c, "ingress-allowlisting-controller",
				resolvers.CidrResolver{Client: c, AnnotationPrefix: resolvers.DefaultPrefix, Recorder: recorder})

			// The group's policy as it was: one old member's CIDR.
			require.NoError(t, w.ApplyMerged(ctx, gw, []*gatewayApiv1.HTTPRoute{testMember(t, c, "old", "192.0.2.1/32")}, "group"))

			err := w.ApplyMerged(ctx, gw, []*gatewayApiv1.HTTPRoute{routeA, routeB}, "group")
			policy := &istiosecurityv1.AuthorizationPolicy{}
			require.NoError(t, c.Get(ctx, merged("my-gw", "group"), policy))
			if !tc.refused {
				require.NoError(t, err)
				assert.NotContains(t, allPolicyCIDRs(policy), "192.0.2.1/32", "written")
				return
			}
			require.ErrorIs(t, err, resolvers.ErrAllowlistTooLarge)
			assert.Equal(t, []string{"192.0.2.1/32"}, allPolicyCIDRs(policy), "the policy keeps its last state")
			close(recorder.Events)
			var got []string
			for e := range recorder.Events {
				got = append(got, e)
			}
			require.Len(t, got, 2, "one Event per member")
			for _, e := range got {
				assert.True(t, strings.HasPrefix(e, "Warning AllowlistTooLarge"), e)
				assert.Contains(t, e, fmt.Sprintf("has %d CIDRs in all, more than %d", 2*half, resolvers.MaxAllowlistCIDRs))
			}
		})
	}
}

// testMember is a route of the group allowed from cidr, with its CIDRs object.
func testMember(t *testing.T, c client.Client, name, cidr string) *gatewayApiv1.HTTPRoute {
	t.Helper()
	require.NoError(t, c.Create(context.Background(), testCIDRs(name, "ns-"+name, cidr)))
	route := testRoute(name, "ns-"+name, name+".example.com")
	route.Annotations["ipam.adevinta.com/allowlist-group"] = name
	return route
}

// TestApplyMergedSharesOneListBetweenMembers verifies that many members naming the same CIDRs
// object give one rule with the list once and every member's host, and count once against the
// size limit: the group holds the list once, not once per member.
func TestApplyMergedSharesOneListBetweenMembers(t *testing.T) {
	ctx := context.Background()
	cidrs := hostCIDRs(0, resolvers.MaxAllowlistCIDRs) // at the limit: once is allowed
	gw := testGateway("gw", "gw-ns")
	c := fake.NewClientBuilder().WithScheme(istioL7Scheme).WithObjects(testCIDRs("big", "ns", cidrs...), gw).Build()
	var siblings []*gatewayApiv1.HTTPRoute
	var hosts []string
	for i := range 20 {
		route := testRoute(fmt.Sprintf("r%02d", i), "ns", fmt.Sprintf("r%02d.example.com", i))
		route.Annotations["ipam.adevinta.com/allowlist-group"] = "big"
		siblings = append(siblings, route)
		hosts = append(hosts, fmt.Sprintf("r%02d.example.com", i))
	}

	require.NoError(t, newIstioL7Writer(c).ApplyMerged(ctx, gw, siblings, "shared"))

	aps := &istiosecurityv1.AuthorizationPolicyList{}
	require.NoError(t, c.List(ctx, aps, client.InNamespace("gw-ns")))
	require.Len(t, aps.Items, 1)
	rules := aps.Items[0].Spec.Rules
	require.Len(t, rules, 1, "one rule for the one list")
	assert.Len(t, rules[0].From[0].Source.RemoteIpBlocks, len(cidrs))
	var got []string
	for _, to := range rules[0].To {
		got = append(got, to.Operation.Hosts...)
	}
	assert.ElementsMatch(t, hosts, got)
}
