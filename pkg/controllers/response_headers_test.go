package controllers

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// TestResponseHeadersAreCapped verifies that a source can't make the controller hold megabytes of
// response headers: Go's default allows 10 MiB, the controller 64 KiB.
func TestResponseHeadersAreCapped(t *testing.T) {
	big := strings.Repeat("a", 8<<10)
	headers := func(n int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			for i := range n {
				w.Header().Add("X-Filler", big+string(rune('a'+i%26)))
			}
			_, _ = w.Write([]byte("- 192.0.2.0/24\n"))
		}
	}

	t.Run("over the cap the fetch fails", func(t *testing.T) {
		server := newSourceServer(t, headers(16)) // 128 KiB
		cidrs := reconcileFromServer(t, server.URL, ipamv1alpha1.Processing{}, CIDRSourceOptions{})
		requireFailedKeepingLastGood(t, cidrs, "")
	})

	t.Run("a few KiB are fine", func(t *testing.T) {
		server := newSourceServer(t, headers(2)) // 16 KiB
		cidrs := reconcileFromServer(t, server.URL, ipamv1alpha1.Processing{}, CIDRSourceOptions{})
		assert.Equal(t, []string{"192.0.2.0/24"}, cidrs.Status.CIDRs)
	})
}

// TestRefusedRedirectTargetIsCutInTheLog verifies that a refused redirect to a long Location
// doesn't put all of it into the log: the target comes from the response.
func TestRefusedRedirectTargetIsCutInTheLog(t *testing.T) {
	long := "/" + strings.Repeat("p", 50<<10)
	server, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example.com"+long, http.StatusFound)
	})
	logs := captureLogs(t)

	cidrs := reconcileFromServer(t, server.URL, ipamv1alpha1.Processing{}, CIDRSourceOptions{Allowlist: []string{server.URL}})

	requireFailedKeepingLastGood(t, cidrs, "source not in allowlist")
	assert.Contains(t, logs.String(), "elsewhere.example.com", "the log still names the target")
	assert.Contains(t, logs.String(), "more bytes left out")
	for _, line := range strings.Split(logs.String(), "\n") {
		assert.Less(t, len(line), 8<<10, "no log line holds the whole target")
	}
}
