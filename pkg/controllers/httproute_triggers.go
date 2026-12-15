package controllers

import (
	"context"
	"maps"

	log "github.com/adevinta/go-log-toolkit"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// Whether an HTTPRoute is attached to a Gateway, and with which hostnames, depends on the
// Gateway's listeners and, for allowedRoutes.namespaces.from: Selector, on the labels of the
// route's namespace. Neither is part of the route, so a change of either reconciles the routes it
// can change. Both read the cache: the Gateway informer is the Gateway controller's, and the
// Namespace one holds metadata only.

// gatewaySpecChanged lets through a created or deleted Gateway, and an update of its spec
// (listeners, hostnames, allowedRoutes), not of its status, which the Gateway's implementation
// writes often.
var gatewaySpecChanged = predicate.Funcs{
	CreateFunc:  func(event.CreateEvent) bool { return true },
	DeleteFunc:  func(event.DeleteEvent) bool { return true },
	GenericFunc: func(event.GenericEvent) bool { return false },
	UpdateFunc: func(e event.UpdateEvent) bool {
		return e.ObjectOld.GetGeneration() != e.ObjectNew.GetGeneration()
	},
}

// namespaceLabelsChanged lets through an update of a namespace's labels. A new namespace has no
// routes yet, and a deleted one takes its routes with it.
var namespaceLabelsChanged = predicate.Funcs{
	CreateFunc:  func(event.CreateEvent) bool { return false },
	DeleteFunc:  func(event.DeleteEvent) bool { return false },
	GenericFunc: func(event.GenericEvent) bool { return false },
	UpdateFunc: func(e event.UpdateEvent) bool {
		return !maps.Equal(e.ObjectOld.GetLabels(), e.ObjectNew.GetLabels())
	},
}

// gatewayRouteEnqueuer enqueues the annotated routes whose parentRefs name the Gateway.
func (r *HTTPRouteAllowlistingReconciler) gatewayRouteEnqueuer() handler.EventHandler {
	return handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, gw client.Object) []reconcile.Request {
		routes := &gatewayApiv1.HTTPRouteList{}
		if err := r.List(ctx, routes); err != nil {
			log.DefaultLogger.WithContext(ctx).Errorf("dropped the change of Gateway %s: listing HTTPRoutes failed, its routes get it at their next change or the resync: %v", client.ObjectKeyFromObject(gw), err)
			return nil
		}
		var requests []reconcile.Request
		for i := range routes.Items {
			route := &routes.Items[i]
			if r.watchedRoute(route) && referencesGateway(route, gw.GetNamespace(), gw.GetName()) {
				requests = append(requests, routeRequest(route))
			}
		}
		return requests
	})
}

// namespaceRouteEnqueuer enqueues the annotated routes of the namespace that have a parent
// Gateway with a listener selecting namespaces by label: only those can change with its labels.
func (r *HTTPRouteAllowlistingReconciler) namespaceRouteEnqueuer() handler.EventHandler {
	return handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, ns client.Object) []reconcile.Request {
		routes := &gatewayApiv1.HTTPRouteList{}
		if err := r.List(ctx, routes, client.InNamespace(ns.GetName())); err != nil {
			log.DefaultLogger.WithContext(ctx).Errorf("dropped the label change of namespace %s: listing its HTTPRoutes failed, they get it at their next change or the resync: %v", ns.GetName(), err)
			return nil
		}
		var requests []reconcile.Request
		for i := range routes.Items {
			route := &routes.Items[i]
			if r.watchedRoute(route) && r.hasSelectorParent(ctx, route) {
				requests = append(requests, routeRequest(route))
			}
		}
		return requests
	})
}

// watchedRoute reports whether the route is one this controller reconciles: it has an allowlist
// or a merge annotation. Others have nothing to change.
func (r *HTTPRouteAllowlistingReconciler) watchedRoute(route *gatewayApiv1.HTTPRoute) bool {
	return hasAllowlistAnnotation(r.CidrResolver.AnnotationPrefix, route) || route.Annotations[r.mergeAnnotation()] != ""
}

// hasSelectorParent reports whether a parent Gateway of the route has a listener with
// allowedRoutes.namespaces.from: Selector. A Gateway it can't read counts as one, so the route is
// reconciled rather than missed.
func (r *HTTPRouteAllowlistingReconciler) hasSelectorParent(ctx context.Context, route *gatewayApiv1.HTTPRoute) bool {
	for _, ref := range route.Spec.ParentRefs {
		if !isGatewayRef(ref) {
			continue
		}
		gw := &gatewayApiv1.Gateway{}
		key := types.NamespacedName{Namespace: parentNamespace(route, ref), Name: string(ref.Name)}
		if err := r.Get(ctx, key, gw); err != nil {
			if client.IgnoreNotFound(err) != nil {
				return true
			}
			continue
		}
		for _, l := range gw.Spec.Listeners {
			if l.AllowedRoutes != nil && l.AllowedRoutes.Namespaces != nil && l.AllowedRoutes.Namespaces.From != nil &&
				*l.AllowedRoutes.Namespaces.From == gatewayApiv1.NamespacesFromSelector {
				return true
			}
		}
	}
	return false
}

// referencesGateway reports whether a parentRef of the route names the Gateway namespace/name.
func referencesGateway(route *gatewayApiv1.HTTPRoute, namespace, name string) bool {
	for _, ref := range route.Spec.ParentRefs {
		if isGatewayRef(ref) && string(ref.Name) == name && parentNamespace(route, ref) == namespace {
			return true
		}
	}
	return false
}

// isGatewayRef reports whether the parentRef is a Gateway (the default kind and group).
func isGatewayRef(ref gatewayApiv1.ParentReference) bool {
	return (ref.Kind == nil || *ref.Kind == "Gateway") && (ref.Group == nil || *ref.Group == gatewayApiv1.GroupName)
}

// parentNamespace is the namespace of the parentRef: the route's own unless it names one.
func parentNamespace(route *gatewayApiv1.HTTPRoute, ref gatewayApiv1.ParentReference) string {
	if ref.Namespace != nil {
		return string(*ref.Namespace)
	}
	return route.Namespace
}

func routeRequest(route *gatewayApiv1.HTTPRoute) reconcile.Request {
	return reconcile.Request{NamespacedName: types.NamespacedName{Namespace: route.Namespace, Name: route.Name}}
}
