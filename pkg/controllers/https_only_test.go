package controllers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// plainHTTPServer is a plain http source, counting the requests it gets.
func plainHTTPServer(t *testing.T, h http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		h(w, r)
	}))
	t.Cleanup(server.Close)
	return server, &hits
}

// TestHTTPSourceRefusedByDefault verifies that a plain http source is not fetched: the response
// becomes an IP allowlist, and anyone on the path could add their own addresses to it.
func TestHTTPSourceRefusedByDefault(t *testing.T) {
	server, hits := plainHTTPServer(t, yamlList("10.0.0.0/16"))

	cidrs := reconcileFromServer(t, server.URL, ipamv1alpha1.Processing{}, CIDRSourceOptions{})

	requireFailedKeepingLastGood(t, cidrs, "plain http source not allowed: use https, or ask the cluster admin (--cidr-source-allow-insecure-http)")
	assert.Zero(t, hits.Load(), "nothing is sent to the source")
}

func TestHTTPSourceAllowedWithTheFlag(t *testing.T) {
	server, _ := plainHTTPServer(t, yamlList("10.0.0.0/16"))

	cidrs := reconcileFromServer(t, server.URL, ipamv1alpha1.Processing{}, CIDRSourceOptions{AllowInsecureHTTP: true})

	assert.Equal(t, []string{"10.0.0.0/16"}, cidrs.Status.CIDRs)
}

// TestHeadersFromNeverSentOverHTTP verifies that a source with headersFrom is refused over plain
// http even with the flag: the values come from Secrets, and would cross the network in clear.
func TestHeadersFromNeverSentOverHTTP(t *testing.T) {
	server, hits := plainHTTPServer(t, yamlList("10.0.0.0/16"))
	ctx := context.TODO()
	scheme, err := Scheme()
	require.NoError(t, err)
	secret := &v1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "api-key", Namespace: "mynamespace"},
		Data:       map[string][]byte{"X-Api-Key": []byte("s3cr3t")},
	}
	cidrs := &ipamv1alpha1.CIDRs{
		ObjectMeta: metav1.ObjectMeta{Name: "my-net", Namespace: "mynamespace"},
		Spec: ipamv1alpha1.CIDRsSpec{CIDRsSource: ipamv1alpha1.CIDRsSource{Location: ipamv1alpha1.CIDRsLocation{
			URI:         server.URL,
			HeadersFrom: []ipamv1alpha1.HeadersFrom{{SecretRef: ipamv1alpha1.ObjectRef{Name: "api-key"}}},
		}}},
		Status: ipamv1alpha1.CIDRsStatus{CIDRs: []string{"127.0.0.1/32"}},
	}
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cidrs, secret).WithStatusSubresource(cidrs).Build()
	reconciler := &CIDRReconciler{
		CIDRs: &ipamv1alpha1.CIDRs{}, CIDRsList: &ipamv1alpha1.CIDRsList{}, Client: fakeClient,
		HTTPHeadersEnabled: true,
		SourceOptions:      CIDRSourceOptions{AllowPrivateDestinations: true, AllowInsecureHTTP: true},
	}

	_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cidrs)})
	require.NoError(t, err)
	require.NoError(t, fakeClient.Get(ctx, client.ObjectKeyFromObject(cidrs), cidrs))

	requireFailedKeepingLastGood(t, cidrs, "headersFrom values are never sent over plain http, use https")
	assert.Zero(t, hits.Load())
}

// TestRedirectToHTTP verifies that an https source can't redirect to plain http, even with the
// flag: a downgrade that only an on-path attacker or a broken feed would ask for.
func TestRedirectToHTTP(t *testing.T) {
	target, targetHits := plainHTTPServer(t, yamlList("10.0.0.0/16"))
	entry, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	})

	for _, allowInsecure := range []bool{false, true} {
		t.Run(fmt.Sprintf("allow-insecure-http=%v", allowInsecure), func(t *testing.T) {
			cidrs := reconcileFromServer(t, entry.URL, ipamv1alpha1.Processing{}, CIDRSourceOptions{AllowInsecureHTTP: allowInsecure})

			requireFailedKeepingLastGood(t, cidrs, "plain http source not allowed: redirect from https to "+target.URL)
			assert.Zero(t, targetHits.Load())
		})
	}
}

func TestRedirectFromHTTPToHTTPSWithTheFlag(t *testing.T) {
	target, _ := countingServer(t, yamlList("10.0.0.0/16"))
	entry, _ := plainHTTPServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	})

	cidrs := reconcileFromServer(t, entry.URL, ipamv1alpha1.Processing{}, CIDRSourceOptions{AllowInsecureHTTP: true})

	assert.Equal(t, []string{"10.0.0.0/16"}, cidrs.Status.CIDRs)
}

func TestURIWithoutHTTPS(t *testing.T) {
	for _, uri := range []string{"ip-ranges.amazonaws.com/ip-ranges.json", "ftp://feeds.example.com/list"} {
		t.Run(uri, func(t *testing.T) {
			cidrs := reconcileFromServer(t, uri, ipamv1alpha1.Processing{}, CIDRSourceOptions{})
			requireFailedKeepingLastGood(t, cidrs, "the uri must start with https://")
		})
	}
}

func TestCheckRedirectScheme(t *testing.T) {
	parse := func(s string) *url.URL {
		u, err := url.Parse(s)
		require.NoError(t, err)
		return u
	}
	hops := func(urls ...string) []*http.Request {
		var via []*http.Request
		for _, u := range urls {
			via = append(via, &http.Request{URL: parse(u)})
		}
		return via
	}

	assert.NoError(t, checkRedirectScheme(parse("https://b.example.com/"), hops("http://a.example.com/"), false), "an upgrade is fine")
	assert.ErrorIs(t, checkRedirectScheme(parse("http://b.example.com/"), hops("http://a.example.com/"), false), errInsecureSource)
	assert.NoError(t, checkRedirectScheme(parse("http://b.example.com/"), hops("http://a.example.com/"), true))
	assert.ErrorIs(t, checkRedirectScheme(parse("http://c.example.com/"), hops("http://a.example.com/", "https://b.example.com/"), true), errInsecureSource,
		"any https hop before makes it a downgrade")
}

func TestInsecureSourceIsAnAccessDenial(t *testing.T) {
	guard, ok := fetchPolicyDenied(checkScheme(&url.URL{Scheme: "http", Host: "a.example.com"}, false, false))
	assert.True(t, ok)
	assert.Equal(t, "insecure-http", guard)
	assert.False(t, CIDRSourceOptions{}.withDefaults().AllowInsecureHTTP, "the zero value allows https only")
}
