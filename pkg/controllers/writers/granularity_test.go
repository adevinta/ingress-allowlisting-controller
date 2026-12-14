package writers

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func TestRouteGranularity(t *testing.T) {
	route := func(annotations map[string]string) *gatewayApiv1.HTTPRoute {
		return &gatewayApiv1.HTTPRoute{ObjectMeta: metav1.ObjectMeta{Annotations: annotations}}
	}
	cases := []struct {
		annotations map[string]string
		want        string
		valid       bool
	}{
		{nil, GranularityRule, true},
		{map[string]string{"p/granularity": ""}, GranularityRule, true},
		{map[string]string{"p/granularity": "rule"}, GranularityRule, true},
		{map[string]string{"p/granularity": "host"}, GranularityHost, true},
		{map[string]string{"other/granularity": "host"}, GranularityRule, true},
		{map[string]string{"p/granularity": "Host"}, GranularityRule, false},
		{map[string]string{"p/granularity": " host"}, GranularityRule, false},
		{map[string]string{"p/granularity": "hosts"}, GranularityRule, false},
	}
	for _, tc := range cases {
		got, valid, note := RouteGranularity(route(tc.annotations), "p")
		assert.Equal(t, tc.want, got, tc.annotations)
		assert.Equal(t, tc.valid, valid, tc.annotations)
		assert.Equal(t, tc.valid, note == "", tc.annotations)
	}

	_, _, note := RouteGranularity(route(map[string]string{"p/granularity": strings.Repeat("x", 1000)}), "p")
	assert.Less(t, len(note), 200, "a long value is cut in the Event")
}
