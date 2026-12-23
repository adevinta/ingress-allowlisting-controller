package controllers

import (
	"context"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers/internal"
)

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
// hostnames. reason is "" when the route is attached, else why it isn't. With byHost, for a writer
// whose policy applies to the whole Gateway by host (Istio), withheld are the hostnames left out
// because another listener serves them too (see foreignHostnames), as "hostname (listener name)".
// A Traefik Middleware is on the route itself, so another listener's hosts are no concern there,
// and leaving them out would only drop the route's own allowlist.
//
// A route the Gateway doesn't accept serves no traffic there, and the hostnames a listener doesn't
// match are ignored for routing. But an Istio AuthorizationPolicy targets the whole Gateway by host,
// so one written for those hostnames would allow its CIDRs on other routes' hosts, e.g. another
// tenant's on another listener. So the policy gets only the hostnames returned here.
//
// A route without hostnames is attached with none: it gets no policy (see Apply), as it would
// cover every host of the listener.
func (r *HTTPRouteAllowlistingReconciler) routeHostnamesOnParentRef(ctx context.Context, route *gatewayApiv1.HTTPRoute, ref gatewayApiv1.ParentReference, gw *gatewayApiv1.Gateway, byHost bool) (hostnames, withheld []string, reason string, err error) {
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
			return nil, nil, "", err
		}
		if ok {
			listeners = append(listeners, l)
		}
	}
	if len(listeners) == 0 {
		return nil, nil, "it is not allowed by the listeners (allowedRoutes)", nil
	}
	hostnames = attachedHostnames(route.Spec.Hostnames, listeners)
	if len(route.Spec.Hostnames) > 0 && len(hostnames) == 0 {
		return nil, nil, "none of its hostnames matches the hostnames of the listeners that allow it", nil
	}
	if !byHost {
		return hostnames, nil, "", nil
	}
	hostnames, withheld, err = r.foreignHostnames(ctx, route, gw, hostnames)
	if err != nil {
		return nil, nil, "", err
	}
	if len(route.Spec.Hostnames) > 0 && len(hostnames) == 0 {
		return nil, withheld, "all its hostnames are also served by listeners that don't allow it: " + strings.Join(withheld, ", "), nil
	}
	return hostnames, withheld, "", nil
}

// foreignHostnames splits hostnames into those the route's policy may have, and those another
// listener of gw also matches while it doesn't allow the route (allowedRoutes), as
// "hostname (listener name)". An Istio AP applies to the whole Gateway by host, on every listener
// and port, so such a host in the route's policy would open that listener's routes for it to the
// route's CIDRs. Listener hostname precedence doesn't help there: Gateway API sends the request to
// the more specific listener, but the AP still matches its host. Only HTTP and HTTPS listeners
// count: an AP rule with hosts matches HTTP requests only.
func (r *HTTPRouteAllowlistingReconciler) foreignHostnames(ctx context.Context, route *gatewayApiv1.HTTPRoute, gw *gatewayApiv1.Gateway, hostnames []string) (kept, withheld []string, err error) {
	var foreign []gatewayApiv1.Listener
	for _, l := range gw.Spec.Listeners {
		if l.Protocol != gatewayApiv1.HTTPProtocolType && l.Protocol != gatewayApiv1.HTTPSProtocolType {
			continue
		}
		allows := listenerAllowsHTTPRoute(l)
		if allows {
			if allows, err = r.listenerAllowsNamespace(ctx, l, route.Namespace, gw.Namespace); err != nil {
				return nil, nil, err
			}
		}
		if !allows {
			foreign = append(foreign, l)
		}
	}
	for _, h := range hostnames {
		i := slices.IndexFunc(foreign, func(l gatewayApiv1.Listener) bool {
			if l.Hostname == nil || *l.Hostname == "" {
				return true // a listener without hostname serves every host
			}
			_, overlap := intersectHostnames(string(*l.Hostname), h)
			return overlap
		})
		if i < 0 {
			kept = append(kept, h)
			continue
		}
		withheld = append(withheld, fmt.Sprintf("%s (listener %s)", h, foreign[i].Name))
	}
	return kept, withheld, nil
}

// routeHostnamesOnGateway is routeHostnamesOnParentRef over all of the route's parentRefs to gw:
// the union of their hostnames, attached if any of them is. For merged policies, which are Istio
// APs: byHost.
func (r *HTTPRouteAllowlistingReconciler) routeHostnamesOnGateway(ctx context.Context, route *gatewayApiv1.HTTPRoute, gw *gatewayApiv1.Gateway) (hostnames []string, attached bool, err error) {
	for _, ref := range gateway.GatewayParentRefs(route) {
		refNS := route.Namespace
		if ref.Namespace != nil {
			refNS = string(*ref.Namespace)
		}
		if string(ref.Name) != gw.Name || refNS != gw.Namespace {
			continue
		}
		hosts, _, reason, err := r.routeHostnamesOnParentRef(ctx, route, ref, gw, true)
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
