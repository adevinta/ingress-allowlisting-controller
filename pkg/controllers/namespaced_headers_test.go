package controllers

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// TestResolveNamespaceNamespacedHeaders verifies that, by default, only a ClusterCIDRs may read
// Secrets and ConfigMaps for headersFrom, and a CIDRs object only with
// --namespaced-cidrs-headers-enabled, from its own namespace.
func TestResolveNamespaceNamespacedHeaders(t *testing.T) {
	ref := ipamv1alpha1.ObjectRef{Name: "token"}

	off := &CIDRReconciler{SourceOptions: CIDRSourceOptions{ClusterHeadersNamespace: "iac"}}
	_, err := off.resolveNamespace("team-a", ref)
	assert.EqualError(t, err, "headersFrom token: only a ClusterCIDRs may read Secrets and ConfigMaps, --namespaced-cidrs-headers-enabled is off")
	ns, err := off.resolveNamespace("", ref)
	require.NoError(t, err)
	assert.Equal(t, "iac", ns, "a ClusterCIDRs still reads from the headers namespace")

	on := &CIDRReconciler{SourceOptions: CIDRSourceOptions{ClusterHeadersNamespace: "iac", NamespacedHeadersEnabled: true}}
	ns, err = on.resolveNamespace("team-a", ref)
	require.NoError(t, err)
	assert.Equal(t, "team-a", ns)
	_, err = on.resolveNamespace("team-a", ipamv1alpha1.ObjectRef{Name: "token", Namespace: "iac"})
	assert.Error(t, err, "still only its own namespace")
}

// TestCIDRsWithHeadersFromRefusedByDefault verifies end to end that a namespaced CIDRs object with
// headersFrom, while namespaced headers are off, sends no request, keeps its last list and says
// why in its condition.
func TestCIDRsWithHeadersFromRefusedByDefault(t *testing.T) {
	ctx := context.Background()
	const ns = "team-a"
	scheme, err := Scheme()
	require.NoError(t, err)
	var requests atomic.Int32
	server := newSourceServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`["192.0.2.0/24"]`))
	}))
	cidrs := &ipamv1alpha1.CIDRs{
		ObjectMeta: metav1.ObjectMeta{Name: "feed", Namespace: ns},
		Spec: ipamv1alpha1.CIDRsSpec{CIDRsSource: ipamv1alpha1.CIDRsSource{Location: ipamv1alpha1.CIDRsLocation{
			URI:         server.URL,
			HeadersFrom: []ipamv1alpha1.HeadersFrom{{SecretRef: ipamv1alpha1.ObjectRef{Name: "shared-credentials"}}},
		}}},
		Status: ipamv1alpha1.CIDRsStatus{CIDRs: []string{"198.51.100.0/24"}},
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cidrs, sharedCredentials(ns)).WithStatusSubresource(cidrs).Build()
	r := &CIDRReconciler{
		SourceOptions:      CIDRSourceOptions{AllowPrivateDestinations: true, ClusterHeadersNamespace: "iac"}, // the test server is on 127.0.0.1
		CIDRs:              &ipamv1alpha1.CIDRs{},
		CIDRsList:          &ipamv1alpha1.CIDRsList{},
		Client:             c,
		HTTPHeadersEnabled: true,
	}

	_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cidrs)})

	assert.Zero(t, requests.Load(), "nothing is fetched")
	require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(cidrs), cidrs))
	assert.Equal(t, []string{"198.51.100.0/24"}, cidrs.Status.CIDRs, "the last list is kept")
	require.Len(t, cidrs.Status.Conditions, 1)
	assert.Equal(t, v1.ConditionFalse, cidrs.Status.Conditions[0].Status)
	assert.Contains(t, cidrs.Status.Conditions[0].Message, "only a ClusterCIDRs may read Secrets and ConfigMaps, --namespaced-cidrs-headers-enabled is off")
}
