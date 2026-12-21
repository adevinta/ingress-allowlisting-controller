package resolvers_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	netv1 "k8s.io/api/networking/v1"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/resolvers"
)

// TestWarningEventNoteFitsTheEventsAPI verifies that a long note is cut: the events API refuses a
// note over 1,024 bytes, and the Event would be lost.
func TestWarningEventNoteFitsTheEventsAPI(t *testing.T) {
	recorder := events.NewFakeRecorder(2)
	r := resolvers.CidrResolver{Recorder: recorder}
	ingress := &netv1.Ingress{ObjectMeta: v1.ObjectMeta{Name: "myingress", Namespace: "mynamespace"}}

	r.WarningEvent(ingress, "SomeReason", "SomeAction", "short note")
	r.WarningEvent(ingress, "SomeReason", "SomeAction", strings.Repeat("x", 5000))
	close(recorder.Events)

	var notes []string
	for e := range recorder.Events {
		// The fake recorder writes "<type> <reason> <note>".
		notes = append(notes, strings.TrimPrefix(e, "Warning SomeReason "))
	}
	if assert.Len(t, notes, 2) {
		assert.Equal(t, "short note", notes[0])
		assert.Equal(t, strings.Repeat("x", 994)+"... (4006 more bytes left out)", notes[1])
		assert.Len(t, notes[1], 1024)
	}
}
