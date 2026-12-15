package controllers

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

func TestRetryAfter(t *testing.T) {
	cases := []struct {
		failingFor, retryInterval, want time.Duration
	}{
		{0, 5 * time.Minute, 5 * time.Minute},
		{3 * time.Minute, 5 * time.Minute, 5 * time.Minute},
		{12 * time.Minute, 5 * time.Minute, 12 * time.Minute},
		{40 * time.Minute, 5 * time.Minute, 40 * time.Minute},
		{5 * time.Hour, 5 * time.Minute, time.Hour},
		{0, 2 * time.Hour, 2 * time.Hour},
		{5 * time.Hour, 2 * time.Hour, 2 * time.Hour},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, retryAfter(tc.failingFor, tc.retryInterval), "failing for %s, retry interval %s", tc.failingFor, tc.retryInterval)
	}
}

// TestFailingSourceBacksOff verifies that a source that keeps failing is retried less and less
// often, after as long as it has been failing, up to an hour. How long it has been failing comes
// from the UpToDate condition, so it survives a restart and needs no state of its own.
func TestFailingSourceBacksOff(t *testing.T) {
	failing := newSourceServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	cases := map[string]struct {
		condition *ipamv1alpha1.Condition
		want      time.Duration
	}{
		"first failure":            {nil, defaultRetryInterval},
		"after a successful fetch": {&ipamv1alpha1.Condition{Status: v1.ConditionTrue, LastTransitionTime: metav1.NewTime(now.Add(-3 * time.Hour))}, defaultRetryInterval},
		"failing for 2 minutes":    {&ipamv1alpha1.Condition{Status: v1.ConditionFalse, LastTransitionTime: metav1.NewTime(now.Add(-2 * time.Minute))}, defaultRetryInterval},
		"failing for 25 minutes":   {&ipamv1alpha1.Condition{Status: v1.ConditionFalse, LastTransitionTime: metav1.NewTime(now.Add(-25 * time.Minute))}, 25 * time.Minute},
		"failing for 3 hours":      {&ipamv1alpha1.Condition{Status: v1.ConditionFalse, LastTransitionTime: metav1.NewTime(now.Add(-3 * time.Hour))}, time.Hour},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			scheme, err := Scheme()
			require.NoError(t, err)
			obj := &ipamv1alpha1.CIDRs{
				ObjectMeta: metav1.ObjectMeta{Name: "feed", Namespace: "ns"},
				Spec: ipamv1alpha1.CIDRsSpec{
					RequeueAfter: &metav1.Duration{Duration: 5 * time.Minute}, // doesn't make a retry sooner
					CIDRsSource:  ipamv1alpha1.CIDRsSource{Location: ipamv1alpha1.CIDRsLocation{URI: failing.URL}},
				},
				Status: ipamv1alpha1.CIDRsStatus{CIDRs: []string{"192.0.2.1/32"}},
			}
			if tc.condition != nil {
				tc.condition.Type = ipamv1alpha1.CIDRsStatusConditionTypeUpToDate
				obj.Status.Conditions = []ipamv1alpha1.Condition{*tc.condition}
			}
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(obj).WithStatusSubresource(obj).Build()
			r := &CIDRReconciler{
				CIDRs: &ipamv1alpha1.CIDRs{}, CIDRsList: &ipamv1alpha1.CIDRsList{}, Client: c,
				SourceOptions: CIDRSourceOptions{AllowPrivateDestinations: true}, // the feed is on 127.0.0.1
				now:           func() time.Time { return now },
			}

			result, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(obj)})

			require.NoError(t, err)
			assert.Equal(t, tc.want, result.RequeueAfter)
		})
	}
}

// TestSlowSourceDoesNotHoldTheProcessing verifies that a source still sending its response doesn't
// keep others from being processed: the body is read before processingLock is taken. With several
// workers (--cidr-source-concurrent-fetches), a few slow sources then don't delay everyone.
func TestSlowSourceDoesNotHoldTheProcessing(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	slow := newSourceServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "- 10.0.0.0/16\n")
		w.(http.Flusher).Flush()
		close(started)
		<-release // the rest of the body comes only later
		_, _ = io.WriteString(w, "- 10.1.0.0/16\n")
	}))
	fast := newSourceServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "- 192.168.0.0/16\n")
	}))

	slowDone := make(chan *ipamv1alpha1.CIDRs)
	go func() { slowDone <- reconcileFromServer(t, slow.URL, ipamv1alpha1.Processing{}, CIDRSourceOptions{}) }()
	<-started

	begin := time.Now()
	fastResult := reconcileFromServer(t, fast.URL, ipamv1alpha1.Processing{}, CIDRSourceOptions{})
	assert.Less(t, time.Since(begin), 2*time.Second, "the fast source doesn't wait for the slow one")
	assert.Equal(t, []string{"192.168.0.0/16"}, fastResult.Status.CIDRs)

	close(release)
	assert.Equal(t, []string{"10.0.0.0/16", "10.1.0.0/16"}, (<-slowDone).Status.CIDRs, "and the slow one gets its whole list")
}
