package controllers

import (
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// TestRefererNotSentOnRedirect verifies that a redirect target doesn't get the source URL in the
// Referer header. Go sets it, query included, and the query can hold a credential (?token=...).
func TestRefererNotSentOnRedirect(t *testing.T) {
	var referer atomic.Value
	target, targetHits := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		referer.Store(r.Header.Get("Referer"))
		yamlList("192.168.0.0/16")(w, r)
	})
	cases := map[string]func(w http.ResponseWriter, r *http.Request){
		"to another origin": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/list", http.StatusFound)
		},
	}
	same, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/list" {
			referer.Store(r.Header.Get("Referer"))
			yamlList("192.168.0.0/16")(w, r)
			return
		}
		http.Redirect(w, r, "/list", http.StatusFound)
	})

	for name, redirect := range cases {
		t.Run(name, func(t *testing.T) {
			referer.Store("unset")
			entry, _ := countingServer(t, redirect)

			cidrs := reconcileFromServer(t, entry.URL+"/feed?token=SECRET", ipamv1alpha1.Processing{}, CIDRSourceOptions{})

			assert.Equal(t, []string{"192.168.0.0/16"}, cidrs.Status.CIDRs)
			assert.EqualValues(t, 1, targetHits.Load())
			assert.Equal(t, "", referer.Load())
		})
	}
	t.Run("within the origin", func(t *testing.T) {
		referer.Store("unset")

		cidrs := reconcileFromServer(t, same.URL+"/feed?token=SECRET", ipamv1alpha1.Processing{}, CIDRSourceOptions{})

		assert.Equal(t, []string{"192.168.0.0/16"}, cidrs.Status.CIDRs)
		assert.Equal(t, "", referer.Load())
	})
}
