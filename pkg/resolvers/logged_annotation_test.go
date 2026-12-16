package resolvers_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	log "github.com/adevinta/go-log-toolkit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	netv1 "k8s.io/api/networking/v1"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/resolvers"
)

// TestNotFoundAnnotationIsCutInTheLog verifies that the warning for an annotation whose names all
// are missing quotes at most 2 KiB of it, and names the object with its namespace. The annotation
// can repeat a name up to the annotation size limit, and the line is logged on every reconcile.
func TestNotFoundAnnotationIsCutInTheLog(t *testing.T) {
	scheme, err := controllers.Scheme()
	require.NoError(t, err)
	var buf bytes.Buffer
	out := log.DefaultLogger.Out
	log.DefaultLogger.SetOutput(&buf)
	t.Cleanup(func() { log.DefaultLogger.SetOutput(out) })

	value := strings.TrimSuffix(strings.Repeat("missing,", 100<<10/len("missing,")), ",")
	ingress := &netv1.Ingress{ObjectMeta: v1.ObjectMeta{Name: "myingress", Namespace: "mynamespace", Annotations: map[string]string{"ipam.adevinta.com/allowlist-group": value}}}
	r := resolvers.CidrResolver{Client: fake.NewClientBuilder().WithScheme(scheme).Build(), AnnotationPrefix: resolvers.DefaultPrefix}

	ips, err := r.GetCidrsFromObject(context.Background(), ingress)
	require.NoError(t, err)
	assert.Equal(t, []string{resolvers.DenyAllCIDR}, ips)

	var line string
	for _, l := range strings.Split(buf.String(), "\n") {
		if strings.Contains(l, "No valid CIDRsList object found") {
			line = l
		}
	}
	require.NotEmpty(t, line, buf.String())
	assert.Less(t, len(line), 4<<10)
	assert.Contains(t, line, "more bytes left out")
	assert.Contains(t, line, "mynamespace/myingress configured to DenyAll")
}
