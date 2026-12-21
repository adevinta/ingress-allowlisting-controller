package controllers

import (
	"context"
	"fmt"
	"slices"
	"strings"

	log "github.com/adevinta/go-log-toolkit"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers/writers"
)

// overlappingPoliciesReason is the reason of the Warning Event warnOverlaps records.
const overlappingPoliciesReason = "OverlappingAllowPolicies"

// maxOverlapNotes caps the overlaps listed in one warning; the rest are counted.
const maxOverlapNotes = 3

// overlapLookups bounds the prefix lookups and parsed CIDRs of one overlap check, a few hundred
// milliseconds. overlapParsedCIDRs bounds what it keeps in memory, about 25 MB: a few hundred
// routes of a few CIDRs each are far below both. The check only warns: past either it stops, so it
// never holds the reconcile worker or takes the pod's memory. Vars, so tests can lower them.
var (
	overlapLookups     = 5_000_000
	overlapParsedCIDRs = 200_000
)

// overlapCheck is a Gateway whose ALLOW policies are checked for overlapping paths at the end of a
// reconcile.
type overlapCheck struct {
	reporter writers.OverlapReporter
	gateway  *gatewayApiv1.Gateway
	// fresh are the rules this reconcile wrote for the route. With replaceMine, they replace the
	// route's own policies in the cache, which may not have the new ones yet, or still have the
	// stale ones the reconcile deletes.
	fresh       []writers.AllowRule
	replaceMine bool
}

// warnOverlaps warns, in the log and as a Warning Event on route, when an ALLOW policy on one of
// the Gateways lets CIDRs reach paths that a policy of the route restricts, or the other way
// round. Istio allows a request when any ALLOW policy matches, so with a route for "/" open to
// everyone, the allowlist of a route for "/admin" on the same host restricts nothing. Nothing is
// changed: the policies cannot follow Gateway API routing (see docs/gateway-api.md). Reads the
// cache only, and never fails the reconcile. A rule's CIDRs are parsed only when its hosts and paths
// overlap a rule it is compared with, and at most once; the same rule is compared once. The work
// and memory are bounded by overlapLookups and overlapParsedCIDRs: past either the check stops with
// a debug line, keeping the overlaps found so far.
func (r *HTTPRouteAllowlistingReconciler) warnOverlaps(ctx context.Context, route *gatewayApiv1.HTTPRoute, mergeKey string, checks []overlapCheck) {
	var notes []string
	budget := writers.NewOverlapBudget(ctx, overlapLookups, overlapParsedCIDRs)
checks:
	for _, check := range checks {
		managed, err := check.reporter.ListForGateway(ctx, r.managedByValue(), check.gateway)
		if err != nil {
			log.DefaultLogger.WithContext(ctx).Debugf("overlap check of HTTPRoute %s/%s skipped: %v", route.Namespace, route.Name, err)
			continue
		}
		var rules []*writers.PreparedRule
		seen := map[string]bool{}
		add := func(rule writers.AllowRule) {
			// Preparing hashes the CIDRs; they are parsed only when a comparison needs them.
			prepared := writers.PrepareRule(rule)
			// The same rule twice gives the same notes: 16 rules of a route with the same
			// CIDRs, hosts and paths are compared once.
			if key := prepared.Key(); !seen[key] {
				seen[key] = true
				rules = append(rules, prepared)
			}
		}
		for _, rule := range check.fresh {
			add(rule)
		}
		for _, obj := range managed {
			for _, rule := range check.reporter.AllowRules(obj, check.gateway, route, mergeKey) {
				if rule.Mine && check.replaceMine {
					continue
				}
				add(rule)
			}
		}
		for i, broad := range rules {
			for j, narrow := range rules {
				if i == j || (!broad.Mine && !narrow.Mine) {
					continue
				}
				// A pair with a policy of another namespace is compared by hosts and paths only:
				// whether its CIDRs contain each other must not show in the warning, or the route's
				// owner could probe the other namespace's allowlist by changing their own. The
				// result is therefore the same whatever the CIDRs are, and says paths overlap.
				foreign := (!broad.Mine && !broad.SameNamespace) || (!narrow.Mine && !narrow.SameNamespace)
				// The route's own deny-all policy opens nothing, as Bypasses says for any pair. Only
				// the route's own side is looked at: the other namespace's CIDRs must not matter.
				var bypasses, ok bool
				if foreign {
					bypasses, ok = (!broad.Mine || !writers.OpensNothing(broad.AllowRule)) && writers.HostsAndPathsOverlap(broad, narrow), true
				} else {
					bypasses, ok = broad.Bypasses(narrow, budget)
				}
				if !ok {
					log.DefaultLogger.WithContext(ctx).Debugf("overlap check of HTTPRoute %s/%s stopped: more than %d prefix lookups or %d parsed CIDRs, or the reconcile ended; %d overlaps found so far", route.Namespace, route.Name, overlapLookups, overlapParsedCIDRs, len(notes))
					break checks
				}
				if bypasses {
					notes = append(notes, overlapNote(broad.AllowRule, narrow.AllowRule, check.gateway))
					if foreign {
						// The Event on the route says nothing of the other namespace's policy; the
						// log, which only operators read, keeps the full detail.
						log.DefaultLogger.WithContext(ctx).Debugf("overlap check of HTTPRoute %s/%s, full detail: %s", route.Namespace, route.Name, foreignOverlapDetail(broad.AllowRule, narrow.AllowRule, check.gateway))
					}
				}
			}
		}
	}
	if len(notes) == 0 {
		return
	}
	notes = slices.Compact(slices.Sorted(slices.Values(notes)))
	shown := notes[:min(len(notes), maxOverlapNotes)]
	msg := strings.Join(shown, "; ")
	if more := len(notes) - len(shown); more > 0 {
		msg += fmt.Sprintf("; and %d more", more)
	}
	msg += ". Istio allows a request when any ALLOW policy matches, whatever route serves it: the narrower allowlist restricts nothing there. Use a hostname per audience, see docs/gateway-api.md#overlapping-paths-on-one-host"
	log.DefaultLogger.WithContext(ctx).Warnf("HTTPRoute %s/%s: %s", route.Namespace, route.Name, msg)
	r.CidrResolver.WarningEvent(route, overlappingPoliciesReason, "WritePolicy", msg)
}

// overlapNote says, from the route's side, which policy opens which paths to more CIDRs. For a
// policy of another namespace it names nothing of it — not its name, hosts or paths: the Event is
// readable by the route's owner, and the pair isn't compared by CIDRs (see the call above), so the
// note only says the paths overlap. The full detail is in the controller log, at debug level
// (foreignOverlapDetail).
func overlapNote(broad, narrow writers.AllowRule, gateway *gatewayApiv1.Gateway) string {
	foreign := func(r writers.AllowRule) bool { return !r.Mine && !r.SameNamespace }
	if foreign(broad) || foreign(narrow) {
		own, direction := narrow, "that policy's CIDRs reach them too"
		if !narrow.Mine {
			own, direction = broad, "this route's CIDRs reach them too"
		}
		where := fmt.Sprintf("paths %s on %s (gateway %s/%s)", listOrAll(own.Paths, "all"), listOrAll(own.Hosts, "all hosts"), gateway.Namespace, gateway.Name)
		return fmt.Sprintf("%s of this route overlap paths of another namespace's AuthorizationPolicy on this gateway: Istio serves a request when any ALLOW policy matches, so %s", where, direction)
	}
	where := fmt.Sprintf("paths %s on %s (gateway %s/%s)", listOrAll(narrow.Paths, "all"), listOrAll(narrow.Hosts, "all hosts"), gateway.Namespace, gateway.Name)
	switch {
	case narrow.Mine && broad.Mine:
		return fmt.Sprintf("%s of merged AuthorizationPolicy %s are also open to the CIDRs of another rule of it", where, narrow.Policy)
	case narrow.Mine:
		return fmt.Sprintf("%s of this route are also open to CIDRs outside its allowlist, by AuthorizationPolicy %s", where, broad.Policy)
	default:
		return fmt.Sprintf("this route's policy also opens %s of AuthorizationPolicy %s to CIDRs outside that policy's allowlist", where, narrow.Policy)
	}
}

// foreignOverlapDetail names both policies of a pair with another namespace's policy, with their
// hosts and paths, for the controller log only. It says nothing of CIDRs: the pair isn't compared
// by them.
func foreignOverlapDetail(broad, narrow writers.AllowRule, gateway *gatewayApiv1.Gateway) string {
	side := func(r writers.AllowRule) string {
		// The rules this reconcile wrote have no policy name: they may not be in the cache yet.
		name := "AuthorizationPolicy " + r.Policy
		if r.Policy == "" {
			name = "this route's policy"
		}
		return fmt.Sprintf("%s (paths %s on %s)", name, listOrAll(r.Paths, "all"), listOrAll(r.Hosts, "all hosts"))
	}
	return fmt.Sprintf("on gateway %s/%s, %s matches requests of %s; CIDRs not compared, one policy is of another namespace", gateway.Namespace, gateway.Name, side(broad), side(narrow))
}

// listOrAll lists values, or says all when there are none. It lists at most maxOverlapValues and
// counts the rest: a merged policy can hold thousands of paths, and the note goes into a log line
// and an Event.
func listOrAll(values []string, all string) string {
	if len(values) == 0 {
		return all
	}
	shown := strings.Join(values[:min(len(values), maxOverlapValues)], ",")
	if more := len(values) - maxOverlapValues; more > 0 {
		shown += fmt.Sprintf(" and %d more", more)
	}
	return shown
}

// maxOverlapValues is how many hosts or paths one overlap note lists.
const maxOverlapValues = 5
