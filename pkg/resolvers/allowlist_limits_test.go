package resolvers

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	netv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// cidrsObject is a CIDRs object in namespace ns with n distinct /32s starting at 10.<first>.0.0.
func cidrsObject(name string, first, n int) *ipamv1alpha1.CIDRs {
	cidrs := make([]string, n)
	for i := range cidrs {
		cidrs[i] = fmt.Sprintf("10.%d.%d.%d/32", first+i>>16, i>>8&0xff, i&0xff)
	}
	return &ipamv1alpha1.CIDRs{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns"}, Status: ipamv1alpha1.CIDRsStatus{CIDRs: cidrs}}
}

// limitsResolver is a resolver over objs, with a recorder for its Events.
func limitsResolver(objs ...client.Object) (*CidrResolver, *events.FakeRecorder) {
	recorder := events.NewFakeRecorder(4 * MaxAllowlistGroups) // it blocks when full: room for a not-found Event per group
	c := fake.NewClientBuilder().WithScheme(cacheMetricsTestScheme).WithObjects(objs...).Build()
	return &CidrResolver{Client: c, AnnotationPrefix: DefaultPrefix, Recorder: recorder}, recorder
}

func annotated(annotations map[string]string) *netv1.NetworkPolicy {
	return &netv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "np", Namespace: "ns", Annotations: annotations}}
}

// TestRepeatedGroupNamesResolveOnce verifies the finding's case: a name repeated thousands of
// times resolved the group again each time, a gigabyte per 300 names of a 10,000-CIDR group. A
// repeated name is now resolved once, and memory follows the size of the result.
func TestRepeatedGroupNamesResolveOnce(t *testing.T) {
	resolver, recorder := limitsResolver(cidrsObject("big", 0, 10_000))
	object := annotated(map[string]string{"ipam.adevinta.com/allowlist-group": strings.TrimSuffix(strings.Repeat("big,", 3000), ",")})

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	got, err := resolver.GetCidrsFromObject(context.Background(), object)
	runtime.ReadMemStats(&after)

	require.NoError(t, err)
	assert.Len(t, got, 10_000)
	assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(50<<20), "about what one group takes, not 3,000 times it")
	assert.Empty(t, recorder.Events, "repeats are not an error")
}

// TestAllowlistGroupLimit verifies that the annotations together may name at most
// MaxAllowlistGroups distinct objects: over it, an ErrAllowlistTooLarge and a Warning Event.
func TestAllowlistGroupLimit(t *testing.T) {
	names := func(prefix string, n int) string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf("%s-%d", prefix, i))
		}
		return strings.Join(out, ",")
	}

	t.Run("at the limit", func(t *testing.T) {
		resolver, _ := limitsResolver()
		_, err := resolver.GetCidrsFromObject(context.Background(), annotated(map[string]string{
			"ipam.adevinta.com/allowlist-group": names("missing", MaxAllowlistGroups),
		}))
		assert.NoError(t, err, "missing groups are not the limit")
	})

	for name, annotations := range map[string]map[string]string{
		"one annotation": {"ipam.adevinta.com/allowlist-group": names("missing", MaxAllowlistGroups+1)},
		"both together": {
			"ipam.adevinta.com/allowlist-group":         names("ns", 40),
			"ipam.adevinta.com/cluster-allowlist-group": names("cluster", 30),
		},
	} {
		t.Run(name, func(t *testing.T) {
			resolver, recorder := limitsResolver()
			_, err := resolver.GetCidrsFromObject(context.Background(), annotated(annotations))
			require.ErrorIs(t, err, ErrAllowlistTooLarge)
			assert.Contains(t, err.Error(), "more than 64 distinct CIDRs and ClusterCIDRs objects")
			requireTooLargeEvent(t, recorder, "more than 64 distinct")
		})
	}
}

// TestAllowlistCIDRLimit verifies that the annotations together may resolve to at most
// MaxAllowlistCIDRs distinct CIDRs. The same CIDRs in several groups count once.
func TestAllowlistCIDRLimit(t *testing.T) {
	var objs []client.Object
	var all []string
	for i := range 6 {
		objs = append(objs, cidrsObject(fmt.Sprint("g", i), i, 10_000))
		all = append(all, fmt.Sprint("g", i))
	}

	t.Run("the same CIDRs count once", func(t *testing.T) {
		same := []client.Object{cidrsObject("a", 0, 10_000), cidrsObject("b", 0, 10_000)}
		resolver, _ := limitsResolver(same...)
		got, err := resolver.GetCidrsFromObject(context.Background(), annotated(map[string]string{"ipam.adevinta.com/allowlist-group": "a,b"}))
		require.NoError(t, err)
		assert.Len(t, got, 10_000)
	})

	t.Run("over the limit", func(t *testing.T) {
		resolver, recorder := limitsResolver(objs...)
		_, err := resolver.GetCidrsFromObject(context.Background(), annotated(map[string]string{"ipam.adevinta.com/allowlist-group": strings.Join(all, ",")}))
		require.ErrorIs(t, err, ErrAllowlistTooLarge)
		assert.Contains(t, err.Error(), "more than 50000 distinct CIDRs")
		requireTooLargeEvent(t, recorder, "more than 50000 distinct CIDRs")
	})

	t.Run("at the limit", func(t *testing.T) {
		resolver, _ := limitsResolver(objs...)
		got, err := resolver.GetCidrsFromObject(context.Background(), annotated(map[string]string{"ipam.adevinta.com/allowlist-group": strings.Join(all[:5], ",")}))
		require.NoError(t, err)
		assert.Len(t, got, MaxAllowlistCIDRs)
	})
}

// TestAllowlistResultUnchanged verifies that the result is what it was: sorted, without
// duplicates, and the deny-all address for an annotation whose groups give nothing. ApplyMerged
// relies on sorted and without duplicates: it tells members' lists apart by their joined CIDRs.
func TestAllowlistResultUnchanged(t *testing.T) {
	a := &ipamv1alpha1.CIDRs{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "ns"}, Status: ipamv1alpha1.CIDRsStatus{CIDRs: []string{"198.51.100.0/24", "192.0.2.0/24"}}}
	b := &ipamv1alpha1.CIDRs{ObjectMeta: metav1.ObjectMeta{Name: "b", Namespace: "ns"}, Status: ipamv1alpha1.CIDRsStatus{CIDRs: []string{"192.0.2.0/24", "not-a-cidr"}}}
	resolver, _ := limitsResolver(a, b)

	got, err := resolver.GetCidrsFromObject(context.Background(), annotated(map[string]string{"ipam.adevinta.com/allowlist-group": " a , b,a "}))
	require.NoError(t, err)
	assert.Equal(t, []string{"192.0.2.0/24", "198.51.100.0/24"}, got)

	got, err = resolver.GetCidrsFromObject(context.Background(), annotated(map[string]string{
		"ipam.adevinta.com/allowlist-group":         "a",
		"ipam.adevinta.com/cluster-allowlist-group": "missing",
	}))
	require.NoError(t, err)
	assert.Equal(t, []string{DenyAllCIDR, "192.0.2.0/24", "198.51.100.0/24"}, got, "as before: the annotation that gives nothing adds the deny-all address")
}

// requireTooLargeEvent finds the AllowlistTooLarge Event among the recorded ones (the not-found
// Events of missing groups come first).
func requireTooLargeEvent(t *testing.T, recorder *events.FakeRecorder, text string) {
	t.Helper()
	for {
		select {
		case e := <-recorder.Events:
			if !strings.Contains(e, AllowlistTooLargeReason) {
				continue
			}
			assert.Contains(t, e, "Warning "+AllowlistTooLargeReason)
			assert.Contains(t, e, text)
			assert.Contains(t, e, "keeps its last CIDRs")
			return
		default:
			t.Fatal("no AllowlistTooLarge Event recorded")
		}
	}
}
