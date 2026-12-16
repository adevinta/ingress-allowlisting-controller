package writers

import (
	"fmt"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/util"
)

// MaxQuotedAnnotation is how much of an invalid annotation value a warning quotes. The warning goes
// into a log line and an Event on every reconcile, and an annotation can be 256 KiB.
const MaxQuotedAnnotation = 64

// The values of the granularity annotation (GranularityAnnotation).
const (
	GranularityRule = "rule" // one policy per route rule, with its paths (the default)
	GranularityHost = "host" // one policy per route, for its hosts, without paths
)

// InvalidGranularityReason is the reason of the Warning Event on an HTTPRoute whose granularity
// annotation is neither "rule" nor "host".
const InvalidGranularityReason = "InvalidGranularity"

// RouteGranularity returns the granularity of route, GranularityRule or GranularityHost. The value is
// matched exactly: anything else, such as "Host" or "hosts", counts as GranularityRule, the default and
// the narrower one. Every place that reads the annotation uses this, so the policies Apply writes and
// the ones the orphan cleanup expects can't disagree. valid is false for such a value; note then says
// what was used, for the route's Event.
func RouteGranularity(route client.Object, prefix string) (granularity string, valid bool, note string) {
	value, set := route.GetAnnotations()[GranularityAnnotation(prefix)]
	switch {
	case !set || value == "" || value == GranularityRule:
		return GranularityRule, true, ""
	case value == GranularityHost:
		return GranularityHost, true, ""
	}
	return GranularityRule, false, fmt.Sprintf("granularity %q is not %q or %q: using %q, one policy per rule",
		util.CutTo(value, MaxQuotedAnnotation), GranularityRule, GranularityHost, GranularityRule)
}
