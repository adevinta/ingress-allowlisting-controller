package controllers

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	workqueue "k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	istiosecurityv1 "istio.io/client-go/pkg/apis/security/v1"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	log "github.com/adevinta/go-log-toolkit"
	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers/internal"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers/writers"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/resolvers"
)

type HTTPRouteAllowlistingReconciler struct {
	client.Client
	APIReader client.Reader // bypasses cache — used by startup cleanup to confirm deletions
	// RouteSelector is --httproute-label-selector, the HTTPRoutes the cache holds. The routes read
	// from the API (see listRoutesFromAPI) are filtered by it too, so a route outside it counts as
	// gone everywhere. Nil means every route.
	RouteSelector labels.Selector
	Scheme        *runtime.Scheme
	Prefix        string
	CidrResolver  resolvers.CidrResolver
	L7Writers     writers.L7WriterRegistry
}

// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups=ipam.adevinta.com,resources=cidrs,verbs=get;list;watch
// +kubebuilder:rbac:groups=ipam.adevinta.com,resources=clustercidrs,verbs=get;list;watch
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=httproutes,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=gateways,verbs=get;list;watch
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=gatewayclasses,verbs=get;list;watch
// +kubebuilder:rbac:groups=security.istio.io,resources=authorizationpolicies,verbs=get;list;watch;create;update;delete
// +kubebuilder:rbac:groups=traefik.io,resources=middlewares,verbs=get;list;watch;create;update;delete

func (r *HTTPRouteAllowlistingReconciler) mergeAnnotation() string {
	return writers.MergeAnnotation(r.CidrResolver.AnnotationPrefix)
}

func (r *HTTPRouteAllowlistingReconciler) managedByValue() string {
	return managedByLabel(r.Prefix)
}

// limitCIDRsPerRule bounds what a writer that copies the route's CIDRs into one policy per rule
// (writers.CIDRsPerRuleWriter) writes for one Gateway: rules × CIDRs at most
// resolvers.MaxAllowlistCIDRs, what one allowlist may have. Otherwise 16 rules with a large list
// put 16 copies of it into the cluster and the controller's cache. Over it, the route gets an
// AllowlistTooLarge Warning Event and keeps its last policies (keep is true), or, when it has none
// yet, the deny-all address, so it isn't left open (*ips is changed, so ips must be this Gateway's
// own copy). kept are the policies kept, when the writer can tell them per Gateway
// (writers.RoutePolicyForGatewayChecker); nil with keep true means all of the writer's policies of
// the route.
func (r *HTTPRouteAllowlistingReconciler) limitCIDRsPerRule(ctx context.Context, route *gatewayApiv1.HTTPRoute, writer writers.L7PolicyWriter, gateway *gatewayApiv1.Gateway, rules int, ips *[]string) (keep bool, kept []client.Object, err error) {
	if _, perRule := writer.(writers.CIDRsPerRuleWriter); !perRule || rules*len(*ips) <= resolvers.MaxAllowlistCIDRs {
		return false, nil, nil
	}
	msg := fmt.Sprintf("allowlist too large for gateway %s/%s: %d rules with %d CIDRs each give %d CIDRs in its AuthorizationPolicies, more than %d",
		gateway.Namespace, gateway.Name, rules, len(*ips), rules*len(*ips), resolvers.MaxAllowlistCIDRs)
	// Judged per Gateway where the writer can tell (Istio): a Gateway the route already has
	// policies for keeps their last CIDRs, a newly attached one gets deny-all, as a new route
	// would. Before, any policy of the route on any Gateway counted, so a new parentRef added
	// while over the limit got no policy at all.
	var has bool
	if checker, ok := writer.(writers.RoutePolicyForGatewayChecker); ok {
		kept, err = checker.RoutePoliciesForGateway(ctx, r.managedByValue(), route, gateway)
		has = len(kept) > 0
	} else {
		has, err = r.hasRoutePolicies(ctx, route)
	}
	if err != nil {
		return false, nil, err
	}
	if has {
		msg += ": its policies keep their last CIDRs, until it has fewer rules or CIDRs"
	} else {
		msg += ": it has no policy yet and gets the deny-all address " + resolvers.DenyAllCIDR + ", until it has fewer rules or CIDRs"
		*ips = []string{resolvers.DenyAllCIDR}
	}
	log.DefaultLogger.WithContext(ctx).Warnf("HTTPRoute %s/%s: %s", route.Namespace, route.Name, msg)
	r.CidrResolver.WarningEvent(route, resolvers.AllowlistTooLargeReason, "WritePolicy", msg)
	return has, kept, nil
}

// hasRoutePolicies reports whether a writer has a policy of the route, not counting merged ones.
func (r *HTTPRouteAllowlistingReconciler) hasRoutePolicies(ctx context.Context, route *gatewayApiv1.HTTPRoute) (bool, error) {
	for _, w := range r.L7Writers {
		policies, err := w.ListForRoute(ctx, r.managedByValue(), route.Namespace, route.Name)
		if err != nil {
			return false, err
		}
		if len(policies) > 0 {
			return true, nil
		}
	}
	return false, nil
}

// Reconcile writes the allowlist policies of one HTTPRoute.
func (r *HTTPRouteAllowlistingReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := log.DefaultLogger.WithContext(ctx).WithField("httproute", req.NamespacedName)

	httproute := gatewayApiv1.HTTPRoute{}
	if err := r.Get(ctx, req.NamespacedName, &httproute); err != nil {
		if client.IgnoreNotFound(err) != nil {
			return ctrl.Result{}, err
		}
		// Route not found — it was deleted or evicted from the cache (e.g. watch-selector label removed).
		return ctrl.Result{}, r.forgetRoute(ctx, req.Namespace, req.Name)
	}
	if !httproute.DeletionTimestamp.IsZero() {
		// Being deleted (finalizers, foreground deletion): handled as gone. Writing its policies or
		// filters again would only fight the garbage collector until it is. Its merge group is
		// rebuilt without it by the sibling watch (mergeSiblingEnqueuer).
		return ctrl.Result{}, r.forgetRoute(ctx, req.Namespace, req.Name)
	}
	log.Debugf("HTTPRoute %s being reconciled. Creating/updating writers...", httproute.GetName())

	parentRefs := gateway.GatewayParentRefs(&httproute)
	if len(parentRefs) == 0 {
		notApplied(ctx, r.CidrResolver, "HTTPRoute", &httproute, "the route has no Gateway parentRef")
	}

	mergeKey := httproute.Annotations[r.mergeAnnotation()]
	if mergeKey != "" {
		if err := writers.ValidateMergeKey(mergeKey); err != nil {
			// Ignored: the route is handled as one without a merge key, so its own policies keep
			// following its CIDRs. Stopping here would freeze them with the old CIDRs, or leave a new
			// route with no policy at all. The startup cleanup ignores the key too (IsOrphaned).
			msg := fmt.Sprintf("%v: ignored, the route gets its own policies until it is fixed", err)
			log.Warnf("HTTPRoute %s/%s: %s", httproute.Namespace, httproute.Name, msg)
			r.CidrResolver.WarningEvent(&httproute, "InvalidMergeKey", "ReadMergeKey", msg)
			mergeKey = ""
		}
	}
	// Clean up merged APs whose group has no member left — also for a route with a merge key:
	// the last member changing its key, or moving to another Gateway, must not leave the old
	// merged AP with its old CIDRs until a restart. The route's own group is kept.
	if err := r.cleanupOrphanedMergedAPs(ctx); err != nil {
		return ctrl.Result{}, err
	}

	granularity, validGranularity, granularityNote := writers.RouteGranularity(&httproute, r.CidrResolver.AnnotationPrefix)
	if !validGranularity {
		log.Warnf("HTTPRoute %s/%s: %s", httproute.Namespace, httproute.Name, granularityNote)
		r.CidrResolver.WarningEvent(&httproute, writers.InvalidGranularityReason, "ReadGranularity", granularityNote)
	}

	// Lazy CIDR resolution: only needed for per-route writers (Traefik always, Istio without mergeKey).
	// Merge-mode routes (Istio + mergeKey) resolve all siblings' CIDRs inside ApplyMerged, so
	// resolving the current route here would be wasted work if no per-route writer is present.
	var allowedIps []string
	var cidrErr error
	var cidrResolved bool
	resolveCIDRs := func() {
		if !cidrResolved {
			// Only this route's own policies count: a merged policy keeps its last state.
			resolveCtx := resolvers.WithAllowlistExists(ctx, func(ctx context.Context) (bool, error) { return r.hasRoutePolicies(ctx, &httproute) })
			allowedIps, cidrErr = r.CidrResolver.GetCidrsFromObject(resolveCtx, &httproute)
			cidrResolved = true
		}
	}

	// invokedWriters tracks which writers were used in this reconcile.
	// Any registered writer not present here had its gateway removed from parentRefs
	// and must have its stale policies cleaned up after the loop.
	invokedWriters := map[string]struct{}{}
	// refusedRefs are the parentRefs whose Gateway doesn't accept the route.
	var refusedRefs []gatewayApiv1.ParentReference
	// mergeRefused are the mergeable writers whose merged policy couldn't be written (one with that
	// name isn't ours): the route keeps its own policies there, see below.
	mergeRefused := map[string]bool{}
	// overlaps are the Gateways whose policies are checked for overlapping paths at the end.
	var overlaps []overlapCheck
	// pathWarned: the PathNotSupported Event is recorded once per reconcile, not per Gateway.
	pathWarned := false
	// keptPolicies are the policies of Gateways over the rules × CIDRs limit, which keep their last
	// state: the stale cleanup leaves them alone, even when the rules' paths changed and their names
	// are no longer produced. Deleting them would leave the Gateway without the route's ALLOW
	// policies until the next reconcile, and Istio allows every request on a Gateway without any.
	// keptAll are the writers that can't tell their kept policies per Gateway: none of the route's
	// policies of theirs is judged stale.
	keptPolicies := map[client.ObjectKey]bool{}
	keptAll := map[string]bool{}

	// pendingPolicies collects the policies of writers that name them after their paths
	// (RulePolicyNamer, Istio), keyed by policy name, to write each name once after the parentRef
	// loop. Two rules of one route, or one rule on two parentRefs to the same Gateway with
	// different listeners, can get the same name, and two writes of one name would each trigger
	// the next reconcile of the route, which writes the other one back: the route would keep
	// writing forever (see writers/policy_names.go). The policy of a name holds the union of its
	// group's hosts and paths, which allows exactly what the separate policies did, since the
	// rules share the route's CIDRs and Istio ORs the to clauses. Paths nil means no path
	// restriction, which is the widest, so one member without paths makes the whole group's nil.
	type pendingPolicy struct {
		writer  writers.L7PolicyWriter
		gateway *gatewayApiv1.Gateway
		cidrs   []string
		hosts   []string
		paths   []string
	}
	pending := map[string]*pendingPolicy{}
	var pendingOrder []string
	queue := func(name string, add *pendingPolicy) {
		got, ok := pending[name]
		if !ok {
			pending[name] = add
			pendingOrder = append(pendingOrder, name)
			return
		}
		for _, h := range add.hosts {
			if !slices.Contains(got.hosts, h) {
				got.hosts = append(got.hosts, h)
			}
		}
		if add.paths == nil {
			got.paths = nil
		} else if got.paths != nil {
			for _, path := range add.paths {
				if !slices.Contains(got.paths, path) {
					got.paths = append(got.paths, path)
				}
			}
		}
	}
	flush := func() error {
		for _, name := range pendingOrder {
			p := pending[name]
			if err := notManaged(ctx, r.CidrResolver, "HTTPRoute", &httproute, p.writer.Apply(ctx, r.Scheme, &httproute, p.gateway, p.cidrs, p.hosts, p.paths)); err != nil {
				return err
			}
			log.Debugf("policy created/updated for HTTPRoute %s → gateway %s/%s", httproute.GetName(), p.gateway.Namespace, p.gateway.Name)
		}
		return nil
	}

	for _, ref := range parentRefs {
		gatewayNS := httproute.Namespace
		if ref.Namespace != nil {
			gatewayNS = string(*ref.Namespace)
		}
		gateway := &gatewayApiv1.Gateway{}
		if err := r.Get(ctx, types.NamespacedName{Name: string(ref.Name), Namespace: gatewayNS}, gateway); err != nil {
			if client.IgnoreNotFound(err) != nil {
				return ctrl.Result{}, err
			}
			notApplied(ctx, r.CidrResolver, "HTTPRoute", &httproute, fmt.Sprintf("gateway %s/%s not found", gatewayNS, ref.Name))
			continue
		}
		gwClass := &gatewayApiv1.GatewayClass{}
		if err := r.Get(ctx, types.NamespacedName{Name: string(gateway.Spec.GatewayClassName)}, gwClass); err != nil {
			if client.IgnoreNotFound(err) != nil {
				return ctrl.Result{}, err
			}
			// The writer is unknown, so nothing is written, but the route's policies keep their
			// last state (keepPoliciesOfMissingClass).
			if err := r.keepPoliciesOfMissingClass(ctx, &httproute, invokedWriters); err != nil {
				return ctrl.Result{}, err
			}
			notApplied(ctx, r.CidrResolver, "HTTPRoute", &httproute, fmt.Sprintf("GatewayClass %s of gateway %s/%s not found: the route's policies for it keep their last state", gateway.Spec.GatewayClassName, gateway.Namespace, gateway.Name))
			continue
		}
		writer, ok := r.L7Writers[string(gwClass.Spec.ControllerName)]
		if !ok {
			notApplied(ctx, r.CidrResolver, "HTTPRoute", &httproute, fmt.Sprintf("controller %s of gateway %s/%s is not supported", gwClass.Spec.ControllerName, gateway.Namespace, gateway.Name))
			continue
		}
		controllerName := string(gwClass.Spec.ControllerName)

		// Only the hostnames the Gateway routes for the route here, and no policy at all for a route
		// it doesn't attach: an Istio AP applies to the whole Gateway by host, so one for other
		// hostnames would allow the route's CIDRs on other routes' hosts, e.g. another tenant's.
		hostnames, withheld, refusal, err := r.routeHostnamesOnParentRef(ctx, &httproute, ref, gateway, controllerName == writers.IstioControllerName)
		if err != nil {
			return ctrl.Result{}, err
		}
		allowed := refusal == ""
		if !allowed {
			notApplied(ctx, r.CidrResolver, "HTTPRoute", &httproute, fmt.Sprintf("not attached to gateway %s/%s, %s: no policy for it on this gateway",
				gateway.Namespace, gateway.Name, refusal))
		} else if len(withheld) > 0 {
			notApplied(ctx, r.CidrResolver, "HTTPRoute", &httproute, fmt.Sprintf("on gateway %s/%s for %s: another listener serves these hostnames and doesn't allow the route, and the policy would open them there too",
				gateway.Namespace, gateway.Name, strings.Join(withheld, ", ")))
		}

		// Mergeable writers (e.g. Istio) with a merge annotation share one AP across the group.
		// Non-mergeable writers (e.g. Traefik) always get a per-route policy regardless of mergeKey.
		if mw, ok := writer.(writers.MergeableL7PolicyWriter); ok && mergeKey != "" {
			// Even when this route isn't allowed: the merged AP is rewritten without it.
			invokedWriters[controllerName] = struct{}{}
			err := r.reconcileMergedGateway(ctx, &httproute, gateway, mw, mergeKey)
			if errors.Is(err, resolvers.ErrAllowlistTooLarge) {
				// A sibling's allowlist is too large (logged, with an Event on that sibling, by the
				// resolver), or the whole group's (an Event on every member, by the writer). The
				// merged policy keeps its last CIDRs until it is fixed; a retry can't fix it.
				return ctrl.Result{}, nil
			}
			if errors.Is(err, writers.ErrPolicyNotManaged) {
				mergeRefused[controllerName] = true
			}
			if err := notManaged(ctx, r.CidrResolver, "HTTPRoute", &httproute, err); err != nil {
				return ctrl.Result{}, err
			}
			if or, ok := writer.(writers.OverlapReporter); ok && err == nil {
				overlaps = append(overlaps, overlapCheck{reporter: or, gateway: gateway})
			}
			continue
		}

		if !allowed {
			// Not marked as invoked: unless another accepted parentRef uses this writer, the
			// cleanup after the loop deletes its policies for the route. Otherwise the stale
			// cleanup below no longer counts this parentRef.
			refusedRefs = append(refusedRefs, ref)
			continue
		}

		// Per-route apply path — Traefik always, Istio when no mergeKey.
		resolveCIDRs()
		if errors.Is(cidrErr, resolvers.ErrAnnotationNotFound) {
			if err := writer.DeleteForRoute(ctx, r.managedByValue(), httproute.Namespace, httproute.Name); err != nil {
				return ctrl.Result{}, err
			}
			invokedWriters[controllerName] = struct{}{}
			continue
		}
		if errors.Is(cidrErr, resolvers.ErrAllowlistTooLarge) {
			// Logged, with an Event, by the resolver. The route's policies keep their last CIDRs:
			// nothing below runs, cleanup included, until the route or its CIDRs change.
			return ctrl.Result{}, nil
		}
		if cidrErr != nil {
			return ctrl.Result{}, cidrErr
		}

		// This Gateway's own copy: the limit below can change it to the deny-all address for this
		// Gateway only, and the next parentRefs must still get the route's CIDRs.
		ips := allowedIps
		var rulePaths [][]string
		if granularity == writers.GranularityRule {
			rulePaths = make([][]string, len(httproute.Spec.Rules))
			for i, rule := range httproute.Spec.Rules {
				rulePaths[i] = translatePaths(writer, rule.Matches)
			}
			keep, kept, err := r.limitCIDRsPerRule(ctx, &httproute, writer, gateway, len(rulePaths), &ips)
			if err != nil {
				return ctrl.Result{}, err
			}
			if keep {
				// This Gateway's policies keep their last CIDRs, as for an allowlist too large. The
				// other parentRefs still run: a Gateway the route is newly attached to gets its
				// deny-all (judged per Gateway). The writer counts as invoked, and the kept
				// policies are left out of the stale cleanup (keptPolicies).
				invokedWriters[controllerName] = struct{}{}
				if kept == nil {
					keptAll[controllerName] = true
				}
				for _, obj := range kept {
					keptPolicies[client.ObjectKeyFromObject(obj)] = true
				}
				continue
			}
		}

		// The rules written below, for the overlap check: the cache may not have them yet.
		check := overlapCheck{gateway: gateway, replaceMine: true}
		check.reporter, _ = writer.(writers.OverlapReporter)
		addRules := func(paths []string) {
			if check.reporter != nil && len(ips) > 0 && len(hostnames) > 0 {
				check.fresh = append(check.fresh, check.reporter.RulesFor("", ips, hostnames, paths)...)
			}
		}

		namer, queuesByName := writer.(writers.RulePolicyNamer)
		switch granularity {
		case writers.GranularityHost:
			// One policy per route, host-matched, no path restriction.
			if queuesByName {
				queue(namer.RulePolicyName(&httproute, gateway, nil), &pendingPolicy{writer, gateway, ips, hostnames, nil})
			} else if err := notManaged(ctx, r.CidrResolver, "HTTPRoute", &httproute, writer.Apply(ctx, r.Scheme, &httproute, gateway, ips, hostnames, nil)); err != nil {
				return ctrl.Result{}, err
			}
			addRules(nil)
		default:
			// granularity=rule (default): one policy per HTTPRoute rule. A writer that can't
			// express some paths gets none for a rule matching only by them: a policy without
			// paths would allow the route's CIDRs on every path of its hosts.
			pathFilter, _ := writer.(writers.UnsupportedPathFilter)
			var unsupportedRules []int
			unsupportedOnly := 0
			for ruleIdx, paths := range rulePaths {
				if pathFilter != nil {
					unsupported, only := pathFilter.UnsupportedPaths(httproute.Spec.Rules[ruleIdx].Matches)
					if unsupported {
						unsupportedRules = append(unsupportedRules, ruleIdx)
					}
					if only {
						unsupportedOnly++
						continue
					}
				}
				if queuesByName {
					queue(namer.RulePolicyName(&httproute, gateway, paths), &pendingPolicy{writer, gateway, ips, hostnames, paths})
				} else if err := notManaged(ctx, r.CidrResolver, "HTTPRoute", &httproute, writer.Apply(ctx, r.Scheme, &httproute, gateway, ips, hostnames, paths)); err != nil {
					return ctrl.Result{}, err
				}
				addRules(paths)
			}
			// Only such rules: no policy at all would leave the Gateway without an ALLOW policy
			// if it is the only route, and Istio then allows every request. A deny-all one closes
			// them (see docs/security.md#istio-allow-or-semantics).
			if unsupportedOnly > 0 && unsupportedOnly == len(rulePaths) {
				denyAll := []string{resolvers.DenyAllCIDR}
				if queuesByName {
					queue(namer.RulePolicyName(&httproute, gateway, nil), &pendingPolicy{writer, gateway, denyAll, hostnames, nil})
				} else if err := notManaged(ctx, r.CidrResolver, "HTTPRoute", &httproute, writer.Apply(ctx, r.Scheme, &httproute, gateway, denyAll, hostnames, nil)); err != nil {
					return ctrl.Result{}, err
				}
			}
			if len(unsupportedRules) > 0 && !pathWarned {
				pathWarned = true
				msg := writers.UnsupportedPathNote(unsupportedRules)
				log.Warnf("HTTPRoute %s/%s: %s", httproute.Namespace, httproute.Name, msg)
				r.CidrResolver.WarningEvent(&httproute, writers.PathNotSupportedReason, "WritePolicy", msg)
			}
			// Fallback: HTTPRoute with no rules — single policy, no path restriction.
			if len(rulePaths) == 0 {
				if queuesByName {
					queue(namer.RulePolicyName(&httproute, gateway, nil), &pendingPolicy{writer, gateway, ips, hostnames, nil})
				} else if err := notManaged(ctx, r.CidrResolver, "HTTPRoute", &httproute, writer.Apply(ctx, r.Scheme, &httproute, gateway, ips, hostnames, nil)); err != nil {
					return ctrl.Result{}, err
				}
				addRules(nil)
			}
		}
		invokedWriters[controllerName] = struct{}{}
		if check.reporter != nil {
			overlaps = append(overlaps, check)
		}
	}

	// Each policy name once, with the union of its group's hosts and paths (pendingPolicies).
	// Nothing queued anything in merge mode, and the cleanups after this judge the route by its
	// policies, so the flush goes first.
	if err := flush(); err != nil {
		return ctrl.Result{}, err
	}

	// A route in a merge group is in the merged policies now: its own policies, from before it
	// joined, go. They would otherwise stay until the next restart, frozen with the CIDRs it had
	// then, and keep allowing them next to the merged policy. Only once the merged policies are
	// written: where one was refused, the route's own policies are all it has.
	if mergeKey != "" {
		for controllerName := range invokedWriters {
			writer := r.L7Writers[controllerName]
			if _, ok := writer.(writers.MergeableL7PolicyWriter); !ok || mergeRefused[controllerName] {
				continue
			}
			if err := writer.DeleteForRoute(ctx, r.managedByValue(), httproute.Namespace, httproute.Name); err != nil {
				return ctrl.Result{}, err
			}
		}
	}

	// Delete all policies for writers that had no matching parentRef this reconcile.
	// This fires when a gateway is removed from the route's parentRefs while the route itself still exists.
	for controllerName, writer := range r.L7Writers {
		if _, used := invokedWriters[controllerName]; !used {
			if err := writer.DeleteForRoute(ctx, r.managedByValue(), httproute.Namespace, httproute.Name); err != nil {
				return ctrl.Result{}, err
			}
			log.Debugf("deleted stale policies for writer %s — no matching parentRef for HTTPRoute %s", controllerName, httproute.GetName())
		}
	}

	// Delete stale per-route policies that this reconcile no longer produces
	// (e.g. rule count reduced, granularity changed). Skipped for merge mode because
	// mergeable writers manage their own AP lifecycle via ApplyMerged/DeleteMerged.
	if mergeKey == "" {
		// Judge the route without the parentRefs its Gateways refused, so their APs are orphaned.
		produced := httproute.DeepCopy()
		if len(refusedRefs) > 0 {
			produced.Spec.ParentRefs = slices.DeleteFunc(produced.Spec.ParentRefs, func(ref gatewayApiv1.ParentReference) bool {
				return slices.ContainsFunc(refusedRefs, func(refused gatewayApiv1.ParentReference) bool { return reflect.DeepEqual(ref, refused) })
			})
		}
		for controllerName, writer := range r.L7Writers {
			if keptAll[controllerName] {
				continue
			}
			owned, err := writer.ListForRoute(ctx, r.managedByValue(), httproute.Namespace, httproute.Name)
			if err != nil {
				return ctrl.Result{}, err
			}
			for _, obj := range owned {
				if keptPolicies[client.ObjectKeyFromObject(obj)] {
					continue
				}
				if writer.IsOrphaned(obj, []gatewayApiv1.HTTPRoute{*produced}) {
					if err := writer.Delete(ctx, obj); err != nil {
						return ctrl.Result{}, err
					}
					log.Infof("Deleted stale policy %s/%s for HTTPRoute %s", obj.GetNamespace(), obj.GetName(), httproute.GetName())
				}
			}
		}
	}

	r.warnOverlaps(ctx, &httproute, mergeKey, overlaps)
	return ctrl.Result{}, nil
}

// keepPoliciesOfMissingClass counts every writer with a policy of the route as invoked, for a
// parentRef whose GatewayClass is missing: deleted, or a restore or restart before it is back.
// Its writer is unknown then, and the cleanup of writers not invoked would otherwise delete the
// route's policies and open it while the class is gone. The ref isn't refused, so the per-route
// stale cleanup keeps them too. Nothing deletes them while the class is missing; once it is back,
// the next reconcile judges them again.
func (r *HTTPRouteAllowlistingReconciler) keepPoliciesOfMissingClass(ctx context.Context, route *gatewayApiv1.HTTPRoute, invokedWriters map[string]struct{}) error {
	for name, w := range r.L7Writers {
		policies, err := w.ListForRoute(ctx, r.managedByValue(), route.Namespace, route.Name)
		if err != nil {
			return err
		}
		if len(policies) > 0 {
			invokedWriters[name] = struct{}{}
		}
	}
	return nil
}

// cleanupRunnable returns a manager.Runnable that waits for the cache to sync and then
// runs orphan cleanup exactly once at startup, independent of the reconcile loop.
func cleanupRunnable(mgr ctrl.Manager, r *HTTPRouteAllowlistingReconciler) manager.Runnable {
	return manager.RunnableFunc(func(ctx context.Context) error {
		if !mgr.GetCache().WaitForCacheSync(ctx) {
			return nil
		}
		r.runStartupCleanup(ctx)
		return nil
	})
}

// runStartupCleanup lists all policies managed by this controller, checks whether the owning
// HTTPRoute still exists and would still produce that policy, and deletes any that are orphaned.
//
// It runs next to the reconcile workers, so for each writer the policies are listed first and the
// routes after them. A policy in the list was then written from a route state the route list
// already has, and a policy written later isn't in the list. With the routes listed first, a
// route created or edited before the policies were listed would be judged by its old state, and
// its fresh policy deleted: a cross-namespace or merged policy has no ownerReference, so nothing
// would write it again until the route changes.
func (r *HTTPRouteAllowlistingReconciler) runStartupCleanup(ctx context.Context) {
	log := log.DefaultLogger.WithContext(ctx)
	log.Infof("Running post-startup orphan cleanup for managed policies")

	for _, writer := range r.L7Writers {
		managed, err := writer.ListManaged(ctx, r.managedByValue())
		if err != nil {
			log.Errorf("startup cleanup: failed to list managed policies: %v", err)
			continue
		}
		if len(managed) == 0 {
			continue // nothing to judge: no need to list the routes
		}
		allRoutes := &gatewayApiv1.HTTPRouteList{}
		if err := r.listRoutesFromAPI(ctx, allRoutes); err != nil {
			log.Errorf("startup cleanup: failed to list HTTPRoutes: %v", err)
			return
		}
		if len(allRoutes.Items) == 0 {
			log.Infof("startup cleanup: no HTTPRoutes found but managed policies exist — skipping to avoid dirty-read deletions")
			continue
		}
		for _, obj := range managed {
			obj := obj
			shouldDelete := writer.IsOrphaned(obj, allRoutes.Items)
			if !shouldDelete {
				// Also delete if the owning route exists but lost its allowlist annotation —
				// the runtime DeleteForRoute would have handled this, but a restart may have missed it.
				ownerNS := obj.GetLabels()[writers.OwnerNamespaceLabel(r.CidrResolver.AnnotationPrefix)]
				ownerName := obj.GetLabels()[writers.OwnerNameLabel(r.CidrResolver.AnnotationPrefix)]
				for i := range allRoutes.Items {
					route := &allRoutes.Items[i]
					if writers.LabelSafe(route.Namespace) == ownerNS && writers.LabelSafe(route.Name) == ownerName {
						if !hasAllowlistAnnotation(r.CidrResolver.AnnotationPrefix, route) {
							shouldDelete = true
						}
						break
					}
				}
			}
			if shouldDelete {
				if err := writer.Delete(ctx, obj); client.IgnoreNotFound(err) != nil {
					log.Errorf("startup cleanup: failed to delete %s/%s: %v", obj.GetNamespace(), obj.GetName(), err)
					continue
				}
				log.Infof("Startup cleanup: deleted orphaned policy %s/%s", obj.GetNamespace(), obj.GetName())
			}
		}
	}
}

// listRoutesFromAPI lists the HTTPRoutes from the API, not the cache, to confirm a deletion. It
// lists only the routes of RouteSelector, as the cache does: a route outside it is not watched, so
// its policies would keep their last CIDRs, with nothing to update them.
func (r *HTTPRouteAllowlistingReconciler) listRoutesFromAPI(ctx context.Context, list *gatewayApiv1.HTTPRouteList) error {
	if r.RouteSelector == nil {
		return r.APIReader.List(ctx, list)
	}
	return r.APIReader.List(ctx, list, client.MatchingLabelsSelector{Selector: r.RouteSelector})
}

// forgetRoute deletes the policies written for the route namespace/name, which is gone or being
// deleted, and its metrics series. The merge group it was in is rebuilt by its other members (see
// mergeSiblingEnqueuer); a merged policy left without members is deleted here.
func (r *HTTPRouteAllowlistingReconciler) forgetRoute(ctx context.Context, namespace, name string) error {
	resolvers.ForgetObject(namespace, "HTTPRoute", name)
	for _, writer := range r.L7Writers {
		if err := writer.DeleteForRoute(ctx, r.managedByValue(), namespace, name); err != nil {
			return err
		}
	}
	return r.deleteEmptyMergedPolicies(ctx)
}

// deleteEmptyMergedPolicies deletes the merged policies no route keeps any more (see IsOrphaned:
// a route of the group pointing to the policy's Gateway). The routes are read from the cache, and,
// only when a policy looks empty, from the API to confirm, as in the startup cleanup. A route being
// deleted doesn't count.
func (r *HTTPRouteAllowlistingReconciler) deleteEmptyMergedPolicies(ctx context.Context) error {
	var cached, confirmed []gatewayApiv1.HTTPRoute
	fromCache := func(ctx context.Context, list *gatewayApiv1.HTTPRouteList) error { return r.List(ctx, list) }
	routes := func(listRoutes func(context.Context, *gatewayApiv1.HTTPRouteList) error, into *[]gatewayApiv1.HTTPRoute) error {
		if *into != nil {
			return nil
		}
		list := &gatewayApiv1.HTTPRouteList{}
		if err := listRoutes(ctx, list); err != nil {
			return err
		}
		*into = []gatewayApiv1.HTTPRoute{}
		for _, route := range list.Items {
			if route.DeletionTimestamp.IsZero() {
				*into = append(*into, route)
			}
		}
		return nil
	}
	for _, writer := range r.L7Writers {
		if _, ok := writer.(writers.MergeableL7PolicyWriter); !ok {
			continue
		}
		managed, err := writer.ListManaged(ctx, r.managedByValue())
		if err != nil {
			return err
		}
		for _, obj := range managed {
			if obj.GetLabels()[writers.OwnerNamespaceLabel(r.CidrResolver.AnnotationPrefix)] != writers.MergedOwnerNamespace {
				continue
			}
			if err := routes(fromCache, &cached); err != nil {
				return err
			}
			if !writer.IsOrphaned(obj, cached) {
				continue
			}
			if err := routes(r.listRoutesFromAPI, &confirmed); err != nil {
				return err
			}
			if !writer.IsOrphaned(obj, confirmed) {
				continue
			}
			if err := writer.Delete(ctx, obj); err != nil {
				return err
			}
			log.DefaultLogger.WithContext(ctx).Infof("Deleted merged AuthorizationPolicy %s/%s: its merge group has no routes left", obj.GetNamespace(), obj.GetName())
		}
	}
	return nil
}

// inMergeGroup reports whether route is a member of the merge group key: it has the key and isn't
// being deleted.
func (r *HTTPRouteAllowlistingReconciler) inMergeGroup(route *gatewayApiv1.HTTPRoute, key string) bool {
	return route.Annotations[r.mergeAnnotation()] == key && route.DeletionTimestamp.IsZero()
}

// cleanupOrphanedMergedAPs deletes every merged AP whose merge group has no member left, on every
// Gateway. It runs on each reconcile with an allowlist annotation, also for a route with a merge
// key: the last member changing its key, or moving to another Gateway, must not leave the old
// merged AP with its old CIDRs until a restart. Its own group is kept — the route is a member of
// it, and the API read below also covers a cache that still shows its old key.
//
// The merged AP's owner-name label holds LabelSafe(mergeKey), which differs from the key when it
// is longer than 63 characters: routes are matched on LabelSafe of their key, and the AP found is
// deleted as it is, since its name can't be rebuilt from the label. The routes are listed at most
// once per call (cache, then API), not once per merged AP, and the API is read only when the
// cache shows a group with no member.
func (r *HTTPRouteAllowlistingReconciler) cleanupOrphanedMergedAPs(ctx context.Context) error {
	log := log.DefaultLogger.WithContext(ctx)
	var cached, confirmed *gatewayApiv1.HTTPRouteList // listed on first need, once per call
	for _, writer := range r.L7Writers {
		mw, ok := writer.(writers.MergeableL7PolicyWriter)
		if !ok {
			continue
		}
		merged, err := mw.ListAllMerged(ctx, r.managedByValue())
		if err != nil {
			return err
		}
		for _, obj := range merged {
			keyLabel := obj.GetLabels()[writers.OwnerNameLabel(r.CidrResolver.AnnotationPrefix)]
			if keyLabel == "" {
				continue
			}
			gwNS, gwName, ok := mw.MergedTargetGateway(obj)
			if !ok {
				continue
			}
			// Check cache: any sibling still in this group on this Gateway?
			if cached == nil {
				cached = &gatewayApiv1.HTTPRouteList{}
				if err := r.List(ctx, cached); err != nil {
					return err
				}
			}
			if r.hasMergeSibling(cached.Items, keyLabel, gwName, gwNS) {
				continue
			}
			// Confirm via direct API read before deleting.
			if confirmed == nil {
				confirmed = &gatewayApiv1.HTTPRouteList{}
				if err := r.listRoutesFromAPI(ctx, confirmed); err != nil {
					return err
				}
			}
			if r.hasMergeSibling(confirmed.Items, keyLabel, gwName, gwNS) {
				continue
			}
			if err := mw.Delete(ctx, obj); err != nil {
				return err
			}
			log.Infof("Deleted orphaned merged AuthorizationPolicy %s/%s: its merge group has no routes left on gateway %s/%s", obj.GetNamespace(), obj.GetName(), gwNS, gwName)
		}
	}
	return nil
}

// hasMergeSibling reports whether one of routes is in the merge group whose merged AP has the
// owner-name label keyLabel (LabelSafe of the key) and points to the Gateway gwName/gwNS.
func (r *HTTPRouteAllowlistingReconciler) hasMergeSibling(routes []gatewayApiv1.HTTPRoute, keyLabel, gwName, gwNS string) bool {
	for i := range routes {
		key := routes[i].Annotations[r.mergeAnnotation()]
		if key != "" && writers.LabelSafe(key) == keyLabel && r.inMergeGroup(&routes[i], key) &&
			httproutePointsToGateway(&routes[i], gwName, gwNS) {
			return true
		}
	}
	return false
}

func (r *HTTPRouteAllowlistingReconciler) reconcileMergedGateway(ctx context.Context, httproute *gatewayApiv1.HTTPRoute, gateway *gatewayApiv1.Gateway, writer writers.MergeableL7PolicyWriter, mergeKey string) error {
	log := log.DefaultLogger.WithContext(ctx)

	allRoutes := &gatewayApiv1.HTTPRouteList{}
	if err := r.List(ctx, allRoutes); err != nil {
		return err
	}

	var siblings []*gatewayApiv1.HTTPRoute
	for idx := range allRoutes.Items {
		sibling := &allRoutes.Items[idx]
		if !r.inMergeGroup(sibling, mergeKey) {
			continue
		}
		if !httproutePointsToGateway(sibling, gateway.Name, gateway.Namespace) {
			continue
		}
		// Siblings the Gateway doesn't attach are left out of the merged AP, and the others enter it
		// with only the hostnames the Gateway routes for them (see routeHostnamesOnParentRef).
		hostnames, attached, err := r.routeHostnamesOnGateway(ctx, sibling, gateway)
		if err != nil {
			return err
		}
		if !attached {
			continue
		}
		sibling = sibling.DeepCopy()
		sibling.Spec.Hostnames = nil
		for _, h := range hostnames {
			sibling.Spec.Hostnames = append(sibling.Spec.Hostnames, gatewayApiv1.Hostname(h))
		}
		siblings = append(siblings, sibling)
	}

	if len(siblings) == 0 {
		// Cache shows no siblings — confirm via direct API read before deleting,
		// to avoid removing the AP on a dirty cache read (same guard as startup cleanup).
		confirmed := &gatewayApiv1.HTTPRouteList{}
		if err := r.listRoutesFromAPI(ctx, confirmed); err != nil {
			return err
		}
		for _, route := range confirmed.Items {
			if !r.inMergeGroup(&route, mergeKey) ||
				!httproutePointsToGateway(&route, gateway.Name, gateway.Namespace) {
				continue
			}
			_, attached, err := r.routeHostnamesOnGateway(ctx, &route, gateway)
			if err != nil {
				return err
			}
			if attached {
				return nil // cache was stale — sibling still exists, skip deletion
			}
		}
		if err := writer.DeleteMerged(ctx, gateway, mergeKey); err != nil {
			return err
		}
		log.Debugf("Deleted merged AuthorizationPolicy for empty group %q → gateway %s/%s", mergeKey, gateway.Namespace, gateway.Name)
		return nil
	}

	if err := writer.ApplyMerged(ctx, gateway, siblings, mergeKey); err != nil {
		return err
	}
	log.Debugf("Merged AuthorizationPolicy created/updated for merge group %q → gateway %s/%s", mergeKey, gateway.Namespace, gateway.Name)
	return nil
}

// mergeSiblingEnqueuer returns an EventHandler that, when an HTTPRoute leaves its merge group
// (the merge key changes, the route is being deleted, or it is deleted), enqueues all remaining
// members of the group so they rebuild the merged AP without the departed route's stale data.
func (r *HTTPRouteAllowlistingReconciler) mergeSiblingEnqueuer() handler.EventHandler {
	return handler.Funcs{
		UpdateFunc: func(ctx context.Context, e event.UpdateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			if key, left := r.leftMergeGroup(e.ObjectOld, e.ObjectNew); left {
				r.enqueueMergeGroup(ctx, e.ObjectNew, key, q)
			}
		},
		DeleteFunc: func(ctx context.Context, e event.DeleteEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			if key := e.Object.GetAnnotations()[r.mergeAnnotation()]; key != "" {
				r.enqueueMergeGroup(ctx, e.Object, key, q)
			}
		},
	}
}

// leftMergeGroup reports whether the update of a route from old to new makes it leave its merge
// group key: the key changed, the route started being deleted, or it stopped pointing to a Gateway:
// the members left there must rebuild that Gateway's merged policy.
func (r *HTTPRouteAllowlistingReconciler) leftMergeGroup(old, new client.Object) (key string, left bool) {
	key = old.GetAnnotations()[r.mergeAnnotation()]
	if key == "" {
		return "", false
	}
	keyChanged := new.GetAnnotations()[r.mergeAnnotation()] != key
	deleting := old.GetDeletionTimestamp().IsZero() && !new.GetDeletionTimestamp().IsZero()
	return key, keyChanged || deleting || leftAGateway(old, new)
}

// leftAGateway reports whether old points to a Gateway new doesn't. A sectionName or port change
// on the same Gateway, or an added parentRef, is not leaving one.
func leftAGateway(old, new client.Object) bool {
	oldRoute, ok := old.(*gatewayApiv1.HTTPRoute)
	newRoute, ok2 := new.(*gatewayApiv1.HTTPRoute)
	if !ok || !ok2 {
		return false
	}
	for _, ref := range gateway.GatewayParentRefs(oldRoute) {
		ns := oldRoute.Namespace // a parentRef without namespace is in the route's own
		if ref.Namespace != nil {
			ns = string(*ref.Namespace)
		}
		if !gateway.RoutePointsToGateway(newRoute, string(ref.Name), ns) {
			return true
		}
	}
	return false
}

// enqueueMergeGroup enqueues the members of merge group key other than route, which left it.
func (r *HTTPRouteAllowlistingReconciler) enqueueMergeGroup(ctx context.Context, route client.Object, key string, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
	routes := &gatewayApiv1.HTTPRouteList{}
	if err := r.List(ctx, routes); err != nil {
		// Only this requeue rebuilds the old group's merged policy, so until then it still
		// allows the route that left.
		log.DefaultLogger.WithContext(ctx).Errorf("dropped merge group change of HTTPRoute %s: listing %T failed, the merged AuthorizationPolicy of group %q keeps the route until a member of the group changes or the resync: %v",
			client.ObjectKeyFromObject(route), routes, key, err)
		return
	}
	for _, member := range routes.Items {
		if member.Annotations[r.mergeAnnotation()] == key && (member.Namespace != route.GetNamespace() || member.Name != route.GetName()) {
			q.Add(reconcile.Request{NamespacedName: types.NamespacedName{Namespace: member.Namespace, Name: member.Name}})
		}
	}
}

func httproutePointsToGateway(httproute *gatewayApiv1.HTTPRoute, gatewayName, gatewayNamespace string) bool {
	return gateway.RoutePointsToGateway(httproute, gatewayName, gatewayNamespace)
}

// translatePaths delegates path translation to the writer if it implements PathTranslator,
// falling back to raw path values for writers that handle their own path semantics.
func translatePaths(writer writers.L7PolicyWriter, matches []gatewayApiv1.HTTPRouteMatch) []string {
	if pt, ok := writer.(writers.PathTranslator); ok {
		return pt.TranslatePaths(matches)
	}
	var paths []string
	for _, match := range matches {
		if match.Path != nil && match.Path.Value != nil {
			paths = append(paths, *match.Path.Value)
		}
	}
	return paths
}

func hasAllowlistAnnotation(annotationPrefix string, obj client.Object) bool {
	keys := resolvers.CidrResolver{AnnotationPrefix: annotationPrefix}
	a := obj.GetAnnotations()
	_, hasLocal := a[keys.Annotation()]
	_, hasCluster := a[keys.ClusterAnnotation()]
	return hasLocal || hasCluster
}

// l7OwnedTypes are the types the HTTPRoute controller watches as its own: those of its writers,
// see l4OwnedTypes.
func l7OwnedTypes(l7 writers.L7WriterRegistry) []client.Object {
	var owned []client.Object
	if _, ok := l7[writers.IstioControllerName]; ok {
		owned = append(owned, &istiosecurityv1.AuthorizationPolicy{})
	}
	if _, ok := l7[writers.TraefikControllerName]; ok {
		owned = append(owned, &writers.TraefikMiddleware{})
	}
	return owned
}

func (r *HTTPRouteAllowlistingReconciler) SetupWithManager(mgr ctrl.Manager, namePrefix string) error {
	r.Prefix = namePrefix
	r.APIReader = mgr.GetAPIReader()
	annotationPredicate := predicate.Funcs{
		CreateFunc: func(e event.CreateEvent) bool {
			return hasAllowlistAnnotation(r.CidrResolver.AnnotationPrefix, e.Object)
		},
		DeleteFunc: func(e event.DeleteEvent) bool {
			return hasAllowlistAnnotation(r.CidrResolver.AnnotationPrefix, e.Object)
		},
		GenericFunc: func(e event.GenericEvent) bool {
			return hasAllowlistAnnotation(r.CidrResolver.AnnotationPrefix, e.Object)
		},
		// Check both old and new: annotation removal must trigger reconcile to clean up the AuthorizationPolicy.
		UpdateFunc: func(e event.UpdateEvent) bool {
			return hasAllowlistAnnotation(r.CidrResolver.AnnotationPrefix, e.ObjectNew) || hasAllowlistAnnotation(r.CidrResolver.AnnotationPrefix, e.ObjectOld)
		},
	}

	if err := mgr.Add(cleanupRunnable(mgr, r)); err != nil {
		return err
	}

	build := ctrl.NewControllerManagedBy(mgr).
		For(&gatewayApiv1.HTTPRoute{}, builder.WithPredicates(annotationPredicate))
	for _, owned := range l7OwnedTypes(r.L7Writers) {
		build = build.Owns(owned)
	}
	build = build.
		Watches(
			&ipamv1alpha1.CIDRs{},
			handler.EnqueueRequestsFromMapFunc(newHTTPRoutesFromCIDRFuncMap(r.Client, r.CidrResolver.Annotation()))).
		Watches(
			&ipamv1alpha1.ClusterCIDRs{},
			handler.EnqueueRequestsFromMapFunc(newHTTPRoutesFromCIDRFuncMap(r.Client, r.CidrResolver.ClusterAnnotation()))).
		Watches(
			&gatewayApiv1.HTTPRoute{},
			r.mergeSiblingEnqueuer(),
			builder.WithPredicates(predicate.Funcs{
				CreateFunc:  func(e event.CreateEvent) bool { return false },
				DeleteFunc:  func(e event.DeleteEvent) bool { return e.Object.GetAnnotations()[r.mergeAnnotation()] != "" },
				GenericFunc: func(e event.GenericEvent) bool { return false },
				UpdateFunc: func(e event.UpdateEvent) bool {
					_, left := r.leftMergeGroup(e.ObjectOld, e.ObjectNew)
					return left
				},
			})).
		// Whether a route is attached, and with which hostnames, depends on its Gateways'
		// listeners and on its namespace's labels: a change of either reconciles the routes it
		// can change (see httproute_triggers.go).
		Watches(&gatewayApiv1.Gateway{}, r.gatewayRouteEnqueuer(), builder.WithPredicates(gatewaySpecChanged)).
		WatchesMetadata(&corev1.Namespace{}, r.namespaceRouteEnqueuer(), builder.WithPredicates(namespaceLabelsChanged))
	if namePrefix != "" {
		build = build.Named(namePrefix + "-httproute")
	}
	return build.Complete(r)
}

func newHTTPRoutesFromCIDRFuncMap(c client.Client, annotation string) handler.MapFunc {
	return newObjectsFromCIDRFuncMap(c, func() client.ObjectList { return &gatewayApiv1.HTTPRouteList{} }, annotation)
}
