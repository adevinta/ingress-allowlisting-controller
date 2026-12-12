package writers

import (
	"fmt"
	"strings"

	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// RegexPathNotSupportedReason is the reason of the Warning Event on an HTTPRoute with
// RegularExpression path matches, which an Istio AuthorizationPolicy can't express.
const RegexPathNotSupportedReason = "RegexPathNotSupported"

// RegexPathFilter is an optional interface of writers whose policies can't express
// RegularExpression path matches (Istio: an AuthorizationPolicy only has exact, prefix and suffix
// paths). The controller fails closed for them: a rule that selects requests only by regex paths
// gets no access, instead of a policy without paths, which would allow the route's CIDRs on every
// path of its hosts.
type RegexPathFilter interface {
	// RegexPaths reports whether matches have a RegularExpression path (regex), and whether they
	// select requests only by such paths (only): then TranslatePaths gives no paths, and a policy
	// for them would allow every path.
	RegexPaths(matches []gatewayApiv1.HTTPRouteMatch) (regex, only bool)
}

// RegexPaths implements RegexPathFilter. A match without a path is PathPrefix "/" (the Gateway API
// default): it selects every path, so the rule is not regex-only.
func (w *IstioL7Writer) RegexPaths(matches []gatewayApiv1.HTTPRouteMatch) (regex, only bool) {
	return regexPaths(matches)
}

func regexPaths(matches []gatewayApiv1.HTTPRouteMatch) (regex, only bool) {
	only = len(matches) > 0
	for _, match := range matches {
		if match.Path != nil && match.Path.Type != nil && *match.Path.Type == gatewayApiv1.PathMatchRegularExpression {
			regex = true
			continue
		}
		only = false
	}
	return regex, regex && only
}

// RegexPathNote is the note of the RegexPathNotSupported Event, for the rules (indexes in
// spec.rules) with RegularExpression path matches.
func RegexPathNote(rules []int) string {
	return fmt.Sprintf("Istio AuthorizationPolicy does not support RegularExpression path matches: "+
		"the RegularExpression paths of rules %s are denied to every client. Use PathPrefix or Exact matches for allowlisted paths", joinInts(rules))
}

func joinInts(values []int) string {
	s := make([]string, len(values))
	for i, v := range values {
		s[i] = fmt.Sprint(v)
	}
	return strings.Join(s, ",")
}
