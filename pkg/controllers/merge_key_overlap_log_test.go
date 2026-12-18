package controllers

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers/writers"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/util"
)

// TestInvalidMergeKeyIsCutInLogsAndEvents verifies that an invalid merge key of 250 KiB is quoted
// only in part: the error goes into a log line and an Event on every reconcile.
func TestInvalidMergeKeyIsCutInLogsAndEvents(t *testing.T) {
	key := "Shop_" + strings.Repeat("x", 250<<10)

	err := writers.ValidateMergeKey(key)
	require.Error(t, err)
	assert.Less(t, len(err.Error()), 1<<10)
	assert.Contains(t, err.Error(), fmt.Sprintf("%q", util.CutTo(key, writers.MaxQuotedAnnotation)))
	assert.Contains(t, err.Error(), `"Shop_xxx`)
	assert.Contains(t, err.Error(), "more bytes left out)")

	route := mergeRoute("my-route", "ns", key)
	c := fake.NewClientBuilder().WithScheme(extendedScheme).
		WithObjects(allowlist("ns"), route, newIstioGatewayClass("istio"), newTestGateway("my-gw", "gw-ns", "istio")).Build()
	r := newHTTPRouteReconciler(t, c, extendedScheme)
	_, err = r.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)})
	require.NoError(t, err)

	events := recordedEvents(t, r.CidrResolver)
	if assert.Len(t, events, 1) {
		assert.Contains(t, events[0], "Warning InvalidMergeKey")
		assert.Less(t, len(events[0]), 1<<10)
	}
}

// TestOverlapNoteListsAFewPaths verifies that an overlap note lists only the first hosts and paths
// and counts the rest: a merged policy can hold thousands of paths.
func TestOverlapNoteListsAFewPaths(t *testing.T) {
	var paths, hosts []string
	for i := range 2000 {
		paths = append(paths, fmt.Sprintf("/admin/%04d", i))
		hosts = append(hosts, fmt.Sprintf("h%04d.example.com", i))
	}
	gateway := &gatewayApiv1.Gateway{ObjectMeta: v1.ObjectMeta{Name: "gw", Namespace: "ns"}}
	note := overlapNote(writers.AllowRule{Policy: "ns/site"}, writers.AllowRule{Mine: true, Policy: "ns/admin", Paths: paths, Hosts: hosts}, gateway)

	assert.Less(t, len(note), 1<<10)
	assert.Contains(t, note, "paths /admin/0000,/admin/0001,/admin/0002,/admin/0003,/admin/0004 and 1995 more on h0000.example.com,")
	assert.Contains(t, note, "h0004.example.com and 1995 more (gateway ns/gw)")
	assert.Equal(t, "/a,/b", listOrAll([]string{"/a", "/b"}, "all"))
	assert.Equal(t, "all", listOrAll(nil, "all"))
}

// TestOverlapEventFitsTheEventsAPI verifies that the overlap Event of a route with a long name and
// a long path stays under the events API's 1,024 bytes, so its owner still gets it.
func TestOverlapEventFitsTheEventsAPI(t *testing.T) {
	long := "/admin/" + strings.Repeat("p", 1000)
	recorded := reconcileOverlap(t, []*gatewayApiv1.HTTPRoute{
		overlapRoute("site-"+strings.Repeat("s", 200), "/", "everyone", nil),
		overlapRoute("admin", long, "office", nil),
	})

	if assert.Len(t, recorded["admin"], 1) {
		note := strings.TrimPrefix(recorded["admin"][0], "Warning OverlappingAllowPolicies ")
		assert.LessOrEqual(t, len(note), 1024)
		assert.Contains(t, note, "more bytes left out)")
	}
}
