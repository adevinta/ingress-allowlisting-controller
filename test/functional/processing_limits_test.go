//go:build functional

package functional

import (
	"context"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// awsRangesURI is the AWS feed: about 10,000 IPv4 prefixes, each a small map. The cases below
// point expressions at it that the controller must refuse or stop, whatever the feed holds.
const awsRangesURI = "https://ip-ranges.amazonaws.com/ip-ranges.json"

// processingCase is a source with an expression the controller must refuse or stop: the fetch
// fails with want in the UpToDate condition, and other sources go on.
type processingCase struct {
	name       string
	processing ipamv1alpha1.Processing
	want       string
	// skip, when set, says why the case doesn't run against this controller.
	skip string
}

func processingCases(controller controllerInfo) []processingCase {
	timeout := controller.flag("cidr-source-processing-timeout", "")
	nestedSkip := ""
	if timeout == "" {
		// On a controller without the processing child this case would hold its processing for
		// hours, and every other source with it.
		nestedSkip = "the controller's arguments don't set --cidr-source-processing-timeout (e.g. =30s): on a controller without the processing child, this case would block its processing for hours"
	}
	if d, err := time.ParseDuration(timeout); err == nil {
		timeout = d.String()
	}
	descentSkip := ""
	if n := controller.flag("cidr-source-jsonpath-recursive-descents", "0"); n != "0" {
		descentSkip = "the controller allows recursive descent (--cidr-source-jsonpath-recursive-descents=" + n + ")"
	}
	return []processingCase{
		{
			// SCAN2 N1: one == on two lists of 10,000 lists of the 10,000 prefixes. The cost limit
			// sees about 20,000, the CEL deadline never looks inside the call, and it would run for
			// hours: the processing child is killed at its time limit.
			name:       "nested-comparison",
			processing: ipamv1alpha1.Processing{CEL: "[data.prefixes.map(x, data.prefixes)].map(a, data.prefixes.map(y, a)).all(b, b == b) ? [] : []"},
			want:       "processing the response took longer than " + timeout,
			skip:       nestedSkip,
		},
		{
			// #141: matches() is not in the environment.
			name:       "cel-matches",
			processing: ipamv1alpha1.Processing{CEL: `data.prefixes.filter(p, p.region.matches("^eu-")).map(p, p.ip_prefix)`},
			want:       "matches() is not available",
		},
		{
			// The CEL cost limit: 10,000 x 10,000 iterations.
			name:       "cel-cost-limit",
			processing: ipamv1alpha1.Processing{CEL: "data.prefixes.map(x, data.prefixes.map(y, y.region)).size() > 0 ? [] : []"},
			want:       "cost limit exceeded",
		},
		{
			// #137 and #146: a string doubled again and again stops at 4 KiB, long before memory.
			name:       "cel-string-doubling",
			processing: ipamv1alpha1.Processing{CEL: "[data.syncToken].map(a, a + a).map(a, a + a).map(a, a + a).map(a, a + a).map(a, a + a).map(a, a + a).map(a, a + a).map(a, a + a).map(a, a + a).map(a, a + a)"},
			want:       "cost limit exceeded",
		},
		{
			// #145: recursive descent is refused unless the admin allows it.
			name:       "jsonpath-recursive-descent",
			processing: ipamv1alpha1.Processing{JSONPath: "{..ip_prefix}"},
			want:       "recursive descent (..) is not supported",
			skip:       descentSkip,
		},
		{
			// #136: at most 8 blocks, each run on the whole response.
			name:       "jsonpath-blocks",
			processing: ipamv1alpha1.Processing{JSONPath: strings.Repeat("{.prefixes[*].ip_prefix}", 9)},
			want:       "at most 8 are accepted",
		},
	}
}

// runProcessingLimitsScenario checks that expressions the controller can't afford are refused or
// stopped with a clear condition, and that a source after them is still processed: one hostile
// object must not stop the others.
func runProcessingLimitsScenario(t *testing.T, ctx context.Context, c client.Client, ns string, controller controllerInfo) {
	if !controller.allowsOrigin(awsRangesURI) {
		t.Skipf("the controller's --cidr-source-allowlist doesn't allow %s", awsRangesURI)
	}
	cases := processingCases(controller)
	for _, pc := range cases {
		if pc.skip != "" {
			continue
		}
		spec := ipamv1alpha1.CIDRsSpec{CIDRsSource: ipamv1alpha1.CIDRsSource{
			Location: ipamv1alpha1.CIDRsLocation{URI: awsRangesURI, Processing: pc.processing},
		}}
		if err := createCIDRs(ctx, c, ns, "limits-"+pc.name, spec); err != nil {
			t.Fatalf("creating CIDRs limits-%s: %v", pc.name, err)
		}
	}
	// Created after the hostile ones, so it is processed after them.
	const after = "limits-after"
	afterSpec := ipamv1alpha1.CIDRsSpec{CIDRsSource: ipamv1alpha1.CIDRsSource{
		Location: ipamv1alpha1.CIDRsLocation{URI: awsRangesURI, Processing: ipamv1alpha1.Processing{
			CEL: `data.prefixes.filter(p, p.service == "ROUTE53_HEALTHCHECKS").map(p, p.ip_prefix)`,
		}},
	}}
	if err := createCIDRs(ctx, c, ns, after, afterSpec); err != nil {
		t.Fatalf("creating CIDRs %s: %v", after, err)
	}

	for _, pc := range cases {
		t.Run(pc.name, func(t *testing.T) {
			if pc.skip != "" {
				t.Skip(pc.skip)
			}
			obj := waitFailedWith(t, ctx, c, ns, "limits-"+pc.name, pc.want)
			if len(obj.Status.CIDRs) != 0 {
				t.Fatalf("a refused source must not give CIDRs, got %v", obj.Status.CIDRs)
			}
		})
	}

	t.Run("a-source-after-them-is-processed", func(t *testing.T) {
		obj := waitUpToDate(t, ctx, c, ns, after)
		if len(obj.Status.CIDRs) == 0 {
			t.Fatalf("status.cidrs is empty")
		}
	})

	t.Run("crd-field-length", func(t *testing.T) {
		// #153: the API server refuses a cel longer than 4,096 bytes, before the controller sees it.
		spec := ipamv1alpha1.CIDRsSpec{CIDRsSource: ipamv1alpha1.CIDRsSource{
			Location: ipamv1alpha1.CIDRsLocation{URI: awsRangesURI, Processing: ipamv1alpha1.Processing{CEL: "data.ips" + strings.Repeat(" ", 4096)}},
		}}
		err := createCIDRs(ctx, c, ns, "limits-too-long", spec)
		if err == nil {
			t.Fatal("a cel of more than 4,096 bytes was accepted: the CRDs of this tree are not applied (kubectl apply -f config/crd/bases)")
		}
		if !strings.Contains(err.Error(), "Too long") {
			t.Fatalf("refused, but not for its length: %v", err)
		}
	})
}
