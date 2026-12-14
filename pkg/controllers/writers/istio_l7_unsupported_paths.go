package writers

import (
	"fmt"
	"strings"

	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// PathNotSupportedReason is the reason of the Warning Event on an HTTPRoute with path matches an
// Istio AuthorizationPolicy can't express (see UnsupportedPathFilter).
const PathNotSupportedReason = "PathNotSupported"

// UnsupportedPathFilter is an optional interface of writers whose policies can't express every path
// match. Istio: an AuthorizationPolicy only has exact, prefix ("/a*") and suffix ("*/a") paths, so it
// can't express a RegularExpression match, nor an Exact or PathPrefix value ending in "*", which it
// would read as a prefix: Exact "/a*" would allow /admin. The controller fails closed for them: a
// rule that selects requests only by such paths gets no access, instead of a policy without paths,
// which would allow the route's CIDRs on every path of its hosts.
type UnsupportedPathFilter interface {
	// UnsupportedPaths reports whether matches have a path the writer can't express (unsupported),
	// and whether they select requests only by such paths (only): then TranslatePaths gives no
	// paths, and a policy for them would allow every path.
	UnsupportedPaths(matches []gatewayApiv1.HTTPRouteMatch) (unsupported, only bool)
}

// UnsupportedPaths implements UnsupportedPathFilter. A match without a path is PathPrefix "/" (the
// Gateway API default): it selects every path, so the rule is not unsupported-only.
func (w *IstioL7Writer) UnsupportedPaths(matches []gatewayApiv1.HTTPRouteMatch) (unsupported, only bool) {
	return unsupportedPaths(matches)
}

func unsupportedPaths(matches []gatewayApiv1.HTTPRouteMatch) (unsupported, only bool) {
	only = len(matches) > 0
	for _, match := range matches {
		if unsupportedPath(match) {
			unsupported = true
			continue
		}
		only = false
	}
	return unsupported, unsupported && only
}

// unsupportedPath reports whether an AuthorizationPolicy can't express the path of match: a
// RegularExpression, or a value ending in "*". Gateway API requires Exact and PathPrefix values to
// start with "/", so a leading "*" can't occur, and Istio reads a "*" in the middle literally.
func unsupportedPath(match gatewayApiv1.HTTPRouteMatch) bool {
	if match.Path == nil {
		return false
	}
	if match.Path.Type != nil && *match.Path.Type == gatewayApiv1.PathMatchRegularExpression {
		return true
	}
	return match.Path.Value != nil && strings.HasSuffix(*match.Path.Value, "*")
}

// UnsupportedPathNote is the note of the PathNotSupported Event, for the rules (indexes in
// spec.rules) with such path matches.
func UnsupportedPathNote(rules []int) string {
	return fmt.Sprintf("Istio AuthorizationPolicy can't express RegularExpression path matches, nor paths ending in \"*\" "+
		"(it reads them as a wildcard): those paths of rules %s are denied to every client. "+
		"Use PathPrefix or Exact matches without a trailing \"*\" for allowlisted paths", joinInts(rules))
}

func joinInts(values []int) string {
	s := make([]string, len(values))
	for i, v := range values {
		s[i] = fmt.Sprint(v)
	}
	return strings.Join(s, ",")
}
