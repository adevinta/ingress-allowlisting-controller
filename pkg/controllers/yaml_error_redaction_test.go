package controllers

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// yamlFailureText is what the UpToDate condition says when a response can't be decoded.
const yamlFailureText = "failed to decode yaml: the response could not be decoded (the details are in the controller log)"

// TestYAMLDecodeErrorDoesNotShowItsCause verifies that the text of a response the decoder refuses
// is not the text of yaml.v3's error: that can quote the response (a mapping key defined twice, an
// anchor it doesn't know), and the error text goes into the condition, readable by whoever can
// read the object. The details stay reachable for the log.
func TestYAMLDecodeErrorDoesNotShowItsCause(t *testing.T) {
	const marker = "response-value-123"

	t.Run("the message is fixed, the cause is kept", func(t *testing.T) {
		for name, body := range map[string]string{
			"a mapping key defined twice": `{"` + marker + `": 1, "` + marker + `": 2}`,
			"an unknown anchor":           `a: *` + marker,
		} {
			_, err := applyProcessor(strings.NewReader(body), ipamv1alpha1.Processing{})
			require.Error(t, err, name)
			assert.Equal(t, yamlFailureText, err.Error(), name)
			assert.NotContains(t, err.Error(), marker, name)

			var decodeErr *yamlDecodeError
			require.True(t, errors.As(err, &decodeErr), "%s: the error is a yamlDecodeError", name)
			assert.Contains(t, decodeErr.cause.Error(), marker, "%s: the details are kept for the log", name)
		}
	})

	t.Run("a syntax error is not shown either", func(t *testing.T) {
		_, err := applyProcessor(strings.NewReader(`{"`+marker+`": [`), ipamv1alpha1.Processing{})
		require.Error(t, err)
		assert.Equal(t, yamlFailureText, err.Error())
	})

	t.Run("an empty response says so: it holds nothing of the response", func(t *testing.T) {
		_, err := applyProcessor(strings.NewReader(""), ipamv1alpha1.Processing{})
		require.Error(t, err)
		assert.Equal(t, "failed to decode yaml: EOF", err.Error())
	})
}

// TestCIDRsYAMLDecodeFailureIsNotShownInTheCondition verifies the same through Reconcile: the
// condition says the decoding failed, the previous list stays, and the details are in the
// controller log.
func TestCIDRsYAMLDecodeFailureIsNotShownInTheCondition(t *testing.T) {
	const marker = "response-value-123"
	ctx := context.Background()
	server := newSourceServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"` + marker + `": 1, "` + marker + `": 2}`))
	}))
	defer server.Close()

	cidrs := &ipamv1alpha1.CIDRs{
		ObjectMeta: metav1.ObjectMeta{Name: "my-net", Namespace: "team-a"},
		Spec: ipamv1alpha1.CIDRsSpec{CIDRsSource: ipamv1alpha1.CIDRsSource{Location: ipamv1alpha1.CIDRsLocation{
			URI: server.URL,
		}}},
		Status: ipamv1alpha1.CIDRsStatus{CIDRs: []string{"192.0.2.0/24"}},
	}
	scheme, err := Scheme()
	require.NoError(t, err)
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cidrs).WithStatusSubresource(cidrs).Build()
	r := &CIDRReconciler{
		Client:        c,
		CIDRs:         &ipamv1alpha1.CIDRs{},
		CIDRsList:     &ipamv1alpha1.CIDRsList{},
		SourceOptions: CIDRSourceOptions{AllowPrivateDestinations: true}, // the test server is on 127.0.0.1
	}
	logs := captureLogs(t)

	_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cidrs)})
	require.NoError(t, err)

	got := &ipamv1alpha1.CIDRs{}
	require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(cidrs), got))
	assert.Equal(t, ipamv1alpha1.CIDRsStateUpdateFailed, got.Status.State)
	assert.Equal(t, []string{"192.0.2.0/24"}, got.Status.CIDRs, "the last list stays")
	require.Len(t, got.Status.Conditions, 1)
	assert.Contains(t, got.Status.Conditions[0].Message, yamlFailureText)
	assert.NotContains(t, got.Status.Conditions[0].Message, marker, "no text of the decoder's error")

	assert.Contains(t, logs.String(), "decoding the response of the CIDR source failed", "the controller log has the failure")
	assert.Contains(t, logs.String(), marker, "and the details of the decoder's error")
	assert.Contains(t, logs.String(), `"cidrs":"my-net"`, "and which source failed")
	assert.Contains(t, logs.String(), `"namespace":"team-a"`)
}

// jsonPathFailureText is what the UpToDate condition says when a JSONPath expression fails on a
// response.
const jsonPathFailureText = "failed to find results: the JSONPath expression failed on the response (the details are in the controller log)"

// TestJSONPathEvalErrorDoesNotShowItsCause verifies that a JSONPath expression failing on a
// response doesn't put client-go's error into the condition: a filter on a value that is not a list
// prints that value, a whole map included. Errors from parsing the expression stay as they are:
// they hold only the expression.
func TestJSONPathEvalErrorDoesNotShowItsCause(t *testing.T) {
	const marker = "response-value-123"
	body := `{"token": "` + marker + `", "nested": {"key": "` + marker + `"}}`

	for name, expression := range map[string]string{
		"a filter on a string": `{.token[?(@.x=="a")]}`,
		"a filter on a map":    `{.nested[?(@.x=="a")]}`,
	} {
		_, err := applyProcessor(strings.NewReader(body), ipamv1alpha1.Processing{JSONPath: expression})
		require.Error(t, err, name)
		assert.Equal(t, jsonPathFailureText, err.Error(), name)

		var pathErr *jsonPathEvalError
		require.True(t, errors.As(err, &pathErr), "%s: the error is a jsonPathEvalError", name)
		assert.Contains(t, pathErr.cause.Error(), marker, "%s: the details are kept for the log", name)
	}

	t.Run("a parse error still shows the expression", func(t *testing.T) {
		_, err := applyProcessor(strings.NewReader(body), ipamv1alpha1.Processing{JSONPath: `{.token[`})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to parse jsonpath")
	})
}

// TestCIDRsJSONPathFailureIsNotShownInTheCondition verifies the same through Reconcile, with the
// details in the log and the source named there.
func TestCIDRsJSONPathFailureIsNotShownInTheCondition(t *testing.T) {
	const marker = "response-value-123"
	ctx := context.Background()
	server := newSourceServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"nested": {"key": "` + marker + `"}}`))
	}))
	defer server.Close()

	cidrs := &ipamv1alpha1.CIDRs{
		ObjectMeta: metav1.ObjectMeta{Name: "my-net", Namespace: "team-a"},
		Spec: ipamv1alpha1.CIDRsSpec{CIDRsSource: ipamv1alpha1.CIDRsSource{Location: ipamv1alpha1.CIDRsLocation{
			URI:        server.URL,
			Processing: ipamv1alpha1.Processing{JSONPath: `{.nested[?(@.x=="a")]}`},
		}}},
		Status: ipamv1alpha1.CIDRsStatus{CIDRs: []string{"192.0.2.0/24"}},
	}
	scheme, err := Scheme()
	require.NoError(t, err)
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cidrs).WithStatusSubresource(cidrs).Build()
	r := &CIDRReconciler{
		Client:        c,
		CIDRs:         &ipamv1alpha1.CIDRs{},
		CIDRsList:     &ipamv1alpha1.CIDRsList{},
		SourceOptions: CIDRSourceOptions{AllowPrivateDestinations: true}, // the test server is on 127.0.0.1
	}
	logs := captureLogs(t)

	_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(cidrs)})
	require.NoError(t, err)

	got := &ipamv1alpha1.CIDRs{}
	require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(cidrs), got))
	assert.Equal(t, []string{"192.0.2.0/24"}, got.Status.CIDRs, "the last list stays")
	require.Len(t, got.Status.Conditions, 1)
	assert.Contains(t, got.Status.Conditions[0].Message, jsonPathFailureText)
	assert.NotContains(t, got.Status.Conditions[0].Message, marker, "no text of client-go's error")

	assert.Contains(t, logs.String(), "the JSONPath expression failed on the response of the CIDR source")
	assert.Contains(t, logs.String(), marker, "the details are in the log")
	assert.Contains(t, logs.String(), `"cidrs":"my-net"`, "with the source named")
}
