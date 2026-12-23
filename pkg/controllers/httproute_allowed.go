package controllers

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers/internal"
)

// allowlistZoneReason is the Reason of the Warning Event on a Gateway whose listeners don't keep
// allowlists apart (allowlistZoneWarning).
const allowlistZoneReason = "AllowlistNotIsolated"

// allowlistZoneWarning says why the Gateway's listeners don't keep allowlists apart, or "" when
// they do. An Istio AP applies to the whole Gateway by host, so a route on one listener can open
// the hostnames of another (docs/security.md): that only matters when the two let different
// namespaces attach and their hostnames overlap, on any port. ListenerSets the Gateway allows add
// listeners it can't see. It only warns: what the routes get doesn't change.
func allowlistZoneWarning(gw *gatewayApiv1.Gateway) string {
	if al := gw.Spec.AllowedListeners; al != nil && al.Namespaces != nil && al.Namespaces.From != nil &&
		*al.Namespaces.From != gatewayApiv1.NamespacesFromNone {
		return fmt.Sprintf("it allows ListenerSets (allowedListeners from %s): their listeners share its allowlisting zone", *al.Namespaces.From)
	}
	var http []gatewayApiv1.Listener
	for _, l := range gw.Spec.Listeners {
		if l.Protocol == gatewayApiv1.HTTPProtocolType || l.Protocol == gatewayApiv1.HTTPSProtocolType {
			http = append(http, l)
		}
	}
	for i, a := range http {
		for _, b := range http[i+1:] {
			if !reflect.DeepEqual(listenerNamespaces(a), listenerNamespaces(b)) && hostnamesOverlap(a.Hostname, b.Hostname) {
				return fmt.Sprintf("listeners %s and %s let different namespaces attach and their hostnames overlap", a.Name, b.Name)
			}
		}
	}
	return ""
}

// listenerNamespaces is the listener's allowedRoutes.namespaces, with Gateway API's default (Same).
func listenerNamespaces(l gatewayApiv1.Listener) gatewayApiv1.RouteNamespaces {
	same := gatewayApiv1.NamespacesFromSame
	ns := gatewayApiv1.RouteNamespaces{From: &same}
	if l.AllowedRoutes != nil && l.AllowedRoutes.Namespaces != nil {
		ns = *l.AllowedRoutes.Namespaces
		if ns.From == nil {
			ns.From = &same
		}
	}
	return ns
}

// hostnamesOverlap reports whether some hostname matches both listener hostnames. A listener
// without hostname matches all.
func hostnamesOverlap(a, b *gatewayApiv1.Hostname) bool {
	if a == nil || b == nil {
		return true
	}
	_, ok := intersectHostnames(string(*a), string(*b))
	return ok
}

// namespaceLabels returns the labels of namespace for allowedRoutes namespace selectors. It reads
// the cache of Namespace metadata, which the HTTPRoute controller watches: a label change
// reconciles the routes it can change (see namespaceRouteEnqueuer). A namespace not in the cache
// is an error, so the route is retried: the cache may not have it yet, and a new namespace
// enqueues nothing.
func (r *HTTPRouteAllowlistingReconciler) namespaceLabels(ctx context.Context, namespace string) (labels.Set, error) {
	ns := &metav1.PartialObjectMetadata{}
	ns.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Namespace"))
	if err := r.Get(ctx, client.ObjectKey{Name: namespace}, ns); err != nil {
		return nil, err
	}
	return labels.Set(ns.GetLabels()), nil
}

// routeHostnamesOnParentRef returns the route's hostnames the Gateway routes for it through this
// parentRef, following the Gateway API attachment rules on the listeners the parentRef targets
// (sectionName, port): allowedRoutes.kinds, allowedRoutes.namespaces, and the listeners'
// hostnames. reason is "" when the route is attached, else why it isn't.
//
// A route the Gateway doesn't accept serves no traffic there, and the hostnames a listener doesn't
// match are ignored for routing. But an Istio AuthorizationPolicy targets the whole Gateway by host,
// so one written for those hostnames would allow its CIDRs on other routes' hosts, e.g. another
// tenant's on another listener. So the policy gets only the hostnames returned here.
//
// A route without hostnames is attached with none: it gets no policy (see Apply), as it would
// cover every host of the listener.
func (r *HTTPRouteAllowlistingReconciler) routeHostnamesOnParentRef(ctx context.Context, route *gatewayApiv1.HTTPRoute, ref gatewayApiv1.ParentReference, gw *gatewayApiv1.Gateway) (hostnames []string, reason string, err error) {
	var listeners []gatewayApiv1.Listener
	for _, l := range gw.Spec.Listeners {
		if ref.SectionName != nil && l.Name != *ref.SectionName {
			continue
		}
		if ref.Port != nil && l.Port != *ref.Port {
			continue
		}
		if !listenerAllowsHTTPRoute(l) {
			continue
		}
		ok, err := r.listenerAllowsNamespace(ctx, l, route.Namespace, gw.Namespace)
		if err != nil {
			return nil, "", err
		}
		if ok {
			listeners = append(listeners, l)
		}
	}
	if len(listeners) == 0 {
		return nil, "it is not allowed by the listeners (allowedRoutes)", nil
	}
	hostnames = attachedHostnames(route.Spec.Hostnames, listeners)
	if len(route.Spec.Hostnames) > 0 && len(hostnames) == 0 {
		return nil, "none of its hostnames matches the hostnames of the listeners that allow it", nil
	}
	return hostnames, "", nil
}

// routeHostnamesOnGateway is routeHostnamesOnParentRef over all of the route's parentRefs to gw:
// the union of their hostnames, attached if any of them is.
func (r *HTTPRouteAllowlistingReconciler) routeHostnamesOnGateway(ctx context.Context, route *gatewayApiv1.HTTPRoute, gw *gatewayApiv1.Gateway) (hostnames []string, attached bool, err error) {
	for _, ref := range gateway.GatewayParentRefs(route) {
		if string(ref.Name) != gw.Name || gateway.ParentNamespace(route, ref) != gw.Namespace {
			continue
		}
		hosts, reason, err := r.routeHostnamesOnParentRef(ctx, route, ref, gw)
		if err != nil {
			return nil, false, err
		}
		if reason == "" {
			attached = true
			hostnames = append(hostnames, hosts...)
		}
	}
	slices.Sort(hostnames)
	return slices.Compact(hostnames), attached, nil
}

// attachedHostnames returns the route hostnames the listeners match, as Gateway API defines it
// (HTTPRouteSpec.Hostnames): a listener without hostname matches all of them; otherwise each
// route hostname intersecting the listener's gives the more specific of the two. Sorted, unique.
func attachedHostnames(routeHostnames []gatewayApiv1.Hostname, listeners []gatewayApiv1.Listener) []string {
	var out []string
	for _, l := range listeners {
		for _, h := range routeHostnames {
			if l.Hostname == nil || *l.Hostname == "" {
				out = append(out, string(h))
				continue
			}
			if match, ok := intersectHostnames(string(*l.Hostname), string(h)); ok {
				out = append(out, match)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// intersectHostnames returns the hostname matched by both a listener hostname and a route
// hostname, either of which may be a wildcard (*.suffix, a suffix match of one or more labels):
// the more specific one.
func intersectHostnames(listener, route string) (string, bool) {
	lWild, rWild := strings.HasPrefix(listener, "*."), strings.HasPrefix(route, "*.")
	switch {
	case !lWild && !rWild:
		return route, listener == route
	case lWild && !rWild:
		return route, strings.HasSuffix(route, listener[1:])
	case !lWild && rWild:
		return listener, strings.HasSuffix(listener, route[1:])
	default:
		lSuffix, rSuffix := listener[1:], route[1:]
		switch {
		case lSuffix == rSuffix || strings.HasSuffix(rSuffix, lSuffix):
			return route, true
		case strings.HasSuffix(lSuffix, rSuffix):
			return listener, true
		}
		return "", false
	}
}

// listenerAllowsHTTPRoute applies allowedRoutes.kinds; without kinds, a listener accepts the
// route kinds of its protocol, which include HTTPRoute for HTTP and HTTPS only.
func listenerAllowsHTTPRoute(l gatewayApiv1.Listener) bool {
	if l.AllowedRoutes == nil || len(l.AllowedRoutes.Kinds) == 0 {
		return l.Protocol == gatewayApiv1.HTTPProtocolType || l.Protocol == gatewayApiv1.HTTPSProtocolType
	}
	for _, k := range l.AllowedRoutes.Kinds {
		group := gatewayApiv1.GroupName
		if k.Group != nil {
			group = string(*k.Group)
		}
		if group == gatewayApiv1.GroupName && k.Kind == "HTTPRoute" {
			return true
		}
	}
	return false
}

// listenerAllowsNamespace applies allowedRoutes.namespaces (default Same). Only Selector reads the
// route namespace's labels.
func (r *HTTPRouteAllowlistingReconciler) listenerAllowsNamespace(ctx context.Context, l gatewayApiv1.Listener, routeNS, gatewayNS string) (bool, error) {
	from := gatewayApiv1.NamespacesFromSame
	var selector *metav1.LabelSelector
	if l.AllowedRoutes != nil && l.AllowedRoutes.Namespaces != nil {
		if l.AllowedRoutes.Namespaces.From != nil {
			from = *l.AllowedRoutes.Namespaces.From
		}
		selector = l.AllowedRoutes.Namespaces.Selector
	}
	switch from {
	case gatewayApiv1.NamespacesFromAll:
		return true, nil
	case gatewayApiv1.NamespacesFromSame:
		return routeNS == gatewayNS, nil
	case gatewayApiv1.NamespacesFromSelector:
		if selector == nil {
			return false, nil
		}
		sel, err := metav1.LabelSelectorAsSelector(selector)
		if err != nil {
			return false, nil // an invalid selector accepts nothing
		}
		nsLabels, err := r.namespaceLabels(ctx, routeNS)
		if err != nil {
			return false, err
		}
		if !sel.Matches(nsLabels) {
			return false, nil
		}
		return true, nil
	default: // None, or a value this version doesn't know
		return false, nil
	}
}
