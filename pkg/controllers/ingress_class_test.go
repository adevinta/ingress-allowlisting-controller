package controllers

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	netv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// classLocalnet is the CIDRs object the test Ingresses name.
var classLocalnet = &ipamv1alpha1.CIDRs{
	ObjectMeta: metav1.ObjectMeta{Name: "localnet", Namespace: "mynamespace"},
	Status:     ipamv1alpha1.CIDRsStatus{CIDRs: []string{"192.0.2.0/24"}},
}

// classIngress is an annotated Ingress of mynamespace, without a class until the test sets one.
func classIngress() *netv1.Ingress {
	return &netv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "mynamespace", Annotations: map[string]string{
			"ipam.adevinta.com/allowlist-group": "localnet",
		}},
	}
}

// ingressClass is an IngressClass served by controller, the default one when defaultClass. The
// default is marked with an annotation, as Kubernetes does — a label there is not the marker.
func ingressClass(name, controller string, defaultClass bool) *netv1.IngressClass {
	ic := &netv1.IngressClass{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: netv1.IngressClassSpec{Controller: controller}}
	if defaultClass {
		ic.Annotations = map[string]string{"ingressclass.kubernetes.io/is-default-class": "true"}
	}
	return ic
}

// reconcileClass reconciles the Ingress and returns the whitelist annotation it got, and the Events.
func reconcileClass(t *testing.T, ingress *netv1.Ingress, extra ...client.Object) (string, []string) {
	t.Helper()
	return reconcileClassWith(t, nil, ingress, extra...)
}

// reconcileClassWith is reconcileClass with a reconciler that configure changes first, if not nil.
func reconcileClassWith(t *testing.T, configure func(*IngressReconciler), ingress *netv1.Ingress, extra ...client.Object) (string, []string) {
	t.Helper()
	objs := append([]client.Object{classLocalnet, ingress}, extra...)
	c := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(objs...).Build()
	r := newIngressReconciler(t, c)
	if configure != nil {
		configure(r)
	}
	_, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ingress)})
	require.NoError(t, err)
	stored := &netv1.Ingress{}
	require.NoError(t, c.Get(context.Background(), client.ObjectKeyFromObject(ingress), stored))
	return stored.Annotations["nginx.ingress.kubernetes.io/whitelist-source-range"], recordedEvents(t, r.CidrResolver)
}

// TestIngressClassChecked verifies that the whitelist annotation is only written for an Ingress
// that ingress-nginx serves: another controller ignores the annotation, so the Ingress would look
// allowlisted while it is served to every client. Where the class isn't determinable — no class
// given and none is the default, or the class object doesn't exist (old clusters) — the
// annotation is written as before, so real nginx setups there get no Event noise.
func TestIngressClassChecked(t *testing.T) {
	t.Run("served by nginx writes the whitelist", func(t *testing.T) {
		ingress := classIngress()
		nginx := "nginx"
		ingress.Spec.IngressClassName = &nginx
		whitelist, events := reconcileClass(t, ingress, ingressClass("nginx", "k8s.io/ingress-nginx", false))

		assert.Equal(t, "192.0.2.0/24", whitelist)
		assert.Empty(t, events)
	})

	t.Run("another controller gets no whitelist and an Event", func(t *testing.T) {
		ingress := classIngress()
		alb := "alb"
		ingress.Spec.IngressClassName = &alb
		whitelist, events := reconcileClass(t, ingress, ingressClass("alb", "ingress.k8s.aws/alb", false))

		assert.Empty(t, whitelist, "its controller would ignore the annotation")
		if assert.Len(t, events, 1) {
			assert.Contains(t, events[0], "Warning AllowlistNotApplied")
			assert.Contains(t, events[0], "not served by ingress-nginx")
		}
	})

	t.Run("the legacy annotation names the class", func(t *testing.T) {
		ingress := classIngress()
		ingress.Annotations["kubernetes.io/ingress.class"] = "nginx"
		whitelist, events := reconcileClass(t, ingress, ingressClass("nginx", "k8s.io/ingress-nginx", false))

		assert.Equal(t, "192.0.2.0/24", whitelist)
		assert.Empty(t, events)
	})

	t.Run("the default class is used when none is given", func(t *testing.T) {
		whitelist, events := reconcileClass(t, classIngress(),
			ingressClass("nginx", "k8s.io/ingress-nginx", true),
			ingressClass("alb", "ingress.k8s.aws/alb", false),
		)

		assert.Equal(t, "192.0.2.0/24", whitelist)
		assert.Empty(t, events)
	})

	t.Run("a label is not the default marker", func(t *testing.T) {
		// Kubernetes marks the default class with an annotation: with only the label, no default
		// is determinable and the annotation is written as before.
		cls := ingressClass("alb", "ingress.k8s.aws/alb", false)
		cls.Labels = map[string]string{"ingressclass.kubernetes.io/is-default-class": "true"}
		whitelist, events := reconcileClass(t, classIngress(), cls)

		assert.Equal(t, "192.0.2.0/24", whitelist)
		assert.Empty(t, events)
	})

	t.Run("a default class of another controller is not nginx", func(t *testing.T) {
		whitelist, events := reconcileClass(t, classIngress(), ingressClass("alb", "ingress.k8s.aws/alb", true))

		assert.Empty(t, whitelist, "the default is ALB: the nginx annotation would be ignored")
		if assert.Len(t, events, 1) {
			assert.Contains(t, events[0], "Warning AllowlistNotApplied")
		}
	})

	t.Run("no class determinable writes it as before", func(t *testing.T) {
		whitelist, events := reconcileClass(t, classIngress())

		assert.Equal(t, "192.0.2.0/24", whitelist)
		assert.Empty(t, events)
	})

	t.Run("an Ingress without allowlist annotation is not checked", func(t *testing.T) {
		// Not this controller's concern: an Event there would warn on every Ingress of another
		// controller in the cluster.
		ingress := classIngress()
		delete(ingress.Annotations, "ipam.adevinta.com/allowlist-group")
		alb := "alb"
		ingress.Spec.IngressClassName = &alb
		whitelist, events := reconcileClass(t, ingress, ingressClass("alb", "ingress.k8s.aws/alb", false))

		assert.Empty(t, whitelist)
		assert.Empty(t, events)
	})

	t.Run("ingress-nginx is recognized by itself", func(t *testing.T) {
		for name, class := range map[string]*netv1.IngressClass{
			"a second install's controller value": ingressClass("internal", "k8s.io/ingress-nginx-internal", false),
			"the chart's label, any controller value": func() *netv1.IngressClass {
				c := ingressClass("internal", "example.com/internal-nginx", false)
				c.Labels = map[string]string{"app.kubernetes.io/name": "ingress-nginx"}
				return c
			}(),
		} {
			t.Run(name, func(t *testing.T) {
				ingress := classIngress()
				internal := "internal"
				ingress.Spec.IngressClassName = &internal
				whitelist, events := reconcileClass(t, ingress, class)

				assert.Equal(t, "192.0.2.0/24", whitelist)
				assert.Empty(t, events)
			})
		}
	})

	t.Run("F5's NGINX Ingress Controller is another controller", func(t *testing.T) {
		// It uses nginx.org annotations and ignores the whitelist one, though its class is often
		// called nginx.
		ingress := classIngress()
		nginx := "nginx"
		ingress.Spec.IngressClassName = &nginx
		whitelist, events := reconcileClass(t, ingress, ingressClass("nginx", "nginx.org/ingress-controller", false))

		assert.Empty(t, whitelist)
		assert.Len(t, events, 1)
	})

	t.Run("an install not recognized by itself is nginx once listed", func(t *testing.T) {
		edge := "edge"
		class := ingressClass("edge", "example.com/edge", false)

		ingress := classIngress()
		ingress.Spec.IngressClassName = &edge
		whitelist, events := reconcileClass(t, ingress, class)
		assert.Empty(t, whitelist, "not listed: another controller")
		if assert.Len(t, events, 1) {
			assert.Contains(t, events[0], "--ingress-nginx-controllers")
		}

		ingress = classIngress()
		ingress.Spec.IngressClassName = &edge
		whitelist, events = reconcileClassWith(t, func(r *IngressReconciler) {
			r.NginxControllers = []string{"example.com/edge"}
		}, ingress, class)
		assert.Equal(t, "192.0.2.0/24", whitelist)
		assert.Empty(t, events)
	})

	t.Run("a legacy annotation without class object is nginx only for nginx", func(t *testing.T) {
		for value, nginx := range map[string]bool{"nginx": true, "alb": false, "gce": false, "nginx-internal": false} {
			t.Run(value, func(t *testing.T) {
				ingress := classIngress()
				ingress.Annotations["kubernetes.io/ingress.class"] = value
				whitelist, events := reconcileClass(t, ingress)

				if nginx {
					assert.Equal(t, "192.0.2.0/24", whitelist, "ingress-nginx's default class")
					assert.Empty(t, events)
				} else {
					assert.Empty(t, whitelist, "only its name to go by, and it isn't nginx")
					if assert.Len(t, events, 1) {
						assert.Contains(t, events[0], "Warning AllowlistNotApplied")
					}
				}
			})
		}
	})

	t.Run("a class object that doesn't exist writes it as before", func(t *testing.T) {
		ingress := classIngress()
		gone := "gone"
		ingress.Spec.IngressClassName = &gone
		whitelist, events := reconcileClass(t, ingress)

		assert.Equal(t, "192.0.2.0/24", whitelist)
		assert.Empty(t, events)
	})
}
