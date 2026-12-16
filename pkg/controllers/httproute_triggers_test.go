package controllers

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// enqueuedBy runs the handler's update event for obj and returns the requests it enqueued.
func enqueuedBy(t *testing.T, h handler.EventHandler, obj client.Object) []string {
	t.Helper()
	q := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[reconcile.Request]())
	defer q.ShutDown()
	h.Update(context.Background(), event.UpdateEvent{ObjectOld: obj, ObjectNew: obj}, q)
	var got []string
	for q.Len() > 0 {
		item, _ := q.Get()
		got = append(got, item.String())
		q.Done(item)
	}
	return got
}

func TestGatewayRouteEnqueuer(t *testing.T) {
	gw := newTestGatewayWithListeners("shared", "infra", "istio", httpListener("http", gatewayApiv1.NamespacesFromAll, nil))
	sameNamespace := allowlistedRoute("local", "infra", gatewayApiv1.ParentReference{Name: "shared"})
	notAnnotated := allowlistedRoute("plain", "team-a", parentRef("shared", "infra"))
	notAnnotated.Annotations = nil
	other := allowlistedRoute("other", "team-a", parentRef("elsewhere", "infra"))
	otherNamespace := allowlistedRoute("same-name", "team-b", gatewayApiv1.ParentReference{Name: "shared"})
	k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
		gw, allowlistedRoute("app", "team-a", parentRef("shared", "infra")), sameNamespace, notAnnotated, other, otherNamespace,
	).Build()
	r := newHTTPRouteReconciler(t, k8sClient, extendedScheme)

	assert.ElementsMatch(t, []string{"team-a/app", "infra/local"}, enqueuedBy(t, r.gatewayRouteEnqueuer(), gw),
		"only the annotated routes naming this Gateway, with the route's namespace as the default")
}

func TestNamespaceRouteEnqueuer(t *testing.T) {
	selectorGW := newTestGatewayWithListeners("shared", "infra", "istio",
		httpListener("http", gatewayApiv1.NamespacesFromSame, nil),
		httpListener("https", gatewayApiv1.NamespacesFromSelector, sharedAccess))
	sameGW := newTestGatewayWithListeners("own", "team-a", "istio", httpListener("http", gatewayApiv1.NamespacesFromSame, nil))
	missing := allowlistedRoute("missing", "team-a", parentRef("gone", "infra"))
	k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
		testNamespace("team-a", nil), selectorGW, sameGW,
		allowlistedRoute("shared", "team-a", parentRef("shared", "infra")),
		allowlistedRoute("own", "team-a", parentRef("own", "team-a")),
		allowlistedRoute("other-ns", "team-b", parentRef("shared", "infra")),
		missing,
	).Build()
	r := newHTTPRouteReconciler(t, k8sClient, extendedScheme)

	ns := &v1.PartialObjectMetadata{ObjectMeta: v1.ObjectMeta{Name: "team-a"}}
	assert.Equal(t, []string{"team-a/shared"}, enqueuedBy(t, r.namespaceRouteEnqueuer(), ns),
		"only the namespace's routes with a parent Gateway that selects namespaces by label")
}

func TestTriggerPredicates(t *testing.T) {
	gw := newTestGatewayWithListeners("shared", "infra", "istio")
	gw.Generation = 1
	statusOnly := gw.DeepCopy()
	statusOnly.Status.Conditions = []v1.Condition{{Type: "Programmed"}}
	specChanged := gw.DeepCopy()
	specChanged.Generation = 2

	assert.False(t, gatewaySpecChanged.Update(event.UpdateEvent{ObjectOld: gw, ObjectNew: statusOnly}), "a status update")
	assert.True(t, gatewaySpecChanged.Update(event.UpdateEvent{ObjectOld: gw, ObjectNew: specChanged}), "a spec update")
	assert.True(t, gatewaySpecChanged.Create(event.CreateEvent{Object: gw}))
	assert.True(t, gatewaySpecChanged.Delete(event.DeleteEvent{Object: gw}))

	ns := testNamespace("team-a", map[string]string{"shared-gateway-access": "true"})
	annotated := ns.DeepCopy()
	annotated.Annotations = map[string]string{"x": "y"}
	unlabelled := ns.DeepCopy()
	unlabelled.Labels = nil

	assert.False(t, namespaceLabelsChanged.Update(event.UpdateEvent{ObjectOld: ns, ObjectNew: annotated}), "only the annotations changed")
	assert.True(t, namespaceLabelsChanged.Update(event.UpdateEvent{ObjectOld: ns, ObjectNew: unlabelled}), "a label removed")
	assert.False(t, namespaceLabelsChanged.Create(event.CreateEvent{Object: ns}), "a new namespace has no routes yet")
	assert.False(t, namespaceLabelsChanged.Delete(event.DeleteEvent{Object: ns}))
}
