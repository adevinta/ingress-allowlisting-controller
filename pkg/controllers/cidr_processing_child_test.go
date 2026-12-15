package controllers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"

	"cel.dev/cel-go/interpreter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// nestedEqualityCEL compares lists of len(data.p) lists of len(data.p) lists in one call: the work
// grows with the cube of the list, and neither the cost limit nor the CEL deadline sees inside the
// call. 1,100 entries took 36 s in the controller itself.
const nestedEqualityCEL = "[data.p.map(x, data.p)].map(a, data.p.map(y, a)).all(b, b == b) ? [] : []"

func numbersBody(n int) string {
	var b strings.Builder
	b.WriteString(`{"p":[`)
	for i := range n {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprint(&b, i)
	}
	b.WriteString("]}")
	return b.String()
}

// oneListOfIPs is [[ip, ip, ...]]: one inner list, which a JSONPath can select many times.
func oneListOfIPs(n int) string {
	return `[["` + strings.Repeat(`1.2.3.4","`, n-1) + `1.2.3.4"]]`
}

func serveBody(t *testing.T, body string, header http.Header) string {
	t.Helper()
	server := newSourceServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for k, v := range header {
			w.Header()[k] = v
		}
		_, _ = w.Write([]byte(body))
	}))
	return server.URL
}

// TestProcessingChildGivesTheSameResults verifies that what the controller did itself comes out
// of the child unchanged: CEL, JSONPath, CSV, the GitHub unwrap and the entries that are dropped.
func TestProcessingChildGivesTheSameResults(t *testing.T) {
	opts := DefaultCIDRSourceOptions()
	cases := map[string]struct {
		body        string
		githubType  string
		processing  ipamv1alpha1.Processing
		wantCIDRs   []string
		wantDropped int
	}{
		"CEL": {
			body:       `{"prefixes":[{"ip_prefix":"10.0.0.0/8","service":"EC2"},{"ip_prefix":"192.0.2.0/24","service":"S3"}]}`,
			processing: ipamv1alpha1.Processing{CEL: `data.prefixes.filter(p, p.service == "EC2").map(p, p.ip_prefix)`},
			wantCIDRs:  []string{"10.0.0.0/8"},
		},
		"JSONPath": {
			body:       `{"ips":["192.0.2.1","198.51.100.0/24"]}`,
			processing: ipamv1alpha1.Processing{JSONPath: "{.ips}"},
			wantCIDRs:  []string{"192.0.2.1/32", "198.51.100.0/24"},
		},
		"CSV, with an entry that is no CIDR": {
			body:        "192.0.2.0/24,nope\n198.51.100.7\n",
			processing:  ipamv1alpha1.Processing{Format: ipamv1alpha1.CSV},
			wantCIDRs:   []string{"192.0.2.0/24", "198.51.100.7/32"},
			wantDropped: 1,
		},
		"a GitHub Contents API response": {
			body:       `{"content":"WyIxOTIuMC4yLjAvMjQiXQ==","encoding":"base64"}`, // ["192.0.2.0/24"]
			githubType: "github.v3; format=json",
			wantCIDRs:  []string{"192.0.2.0/24"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cidrs, dropped, err := processInChildProcess(context.Background(), []byte(tc.body), tc.githubType, tc.processing, opts)
			require.NoError(t, err)
			assert.Equal(t, tc.wantCIDRs, cidrs)
			assert.Equal(t, tc.wantDropped, dropped)
		})
	}
}

// TestProcessingChildStopsWhatNoOtherLimitStops verifies the findings no limit of the processing
// itself stopped: the child is killed at its time or memory limit, the fetch fails with a clear
// text, the last list stays, and the controller goes on.
func TestProcessingChildStopsWhatNoOtherLimitStops(t *testing.T) {
	t.Run("a CEL comparison that runs for minutes is killed at the processing timeout", func(t *testing.T) {
		logs := captureLogs(t)
		start := time.Now()
		cidrs := reconcileFromServer(t, serveBody(t, numbersBody(1100), nil), ipamv1alpha1.Processing{CEL: nestedEqualityCEL},
			CIDRSourceOptions{ProcessingTimeout: 2 * time.Second})

		assert.Less(t, time.Since(start), 10*time.Second, "killed at the limit, not after the 36 s it needs")
		requireFailedKeepingLastGood(t, cidrs, "processing the response took longer than 2s: the expression may be too complex for this response")
		assert.Contains(t, logs.String(), `"limit":"processing-timeout"`)
		assert.Contains(t, logs.String(), `"configured":"2s"`)
	})

	t.Run("a JSONPath that copies one list 48 times is stopped at the memory limit", func(t *testing.T) {
		start := time.Now()
		cidrs := reconcileFromServer(t, serveBody(t, oneListOfIPs(300_000), nil),
			ipamv1alpha1.Processing{JSONPath: "{range [0,0,0,0,0,0,0,0]}{[*]}{[*]}{[*]}{[*]}{[*]}{[*]}{end}"},
			CIDRSourceOptions{ProcessingMemoryBytes: 64 << 20})

		assert.Less(t, time.Since(start), 10*time.Second)
		requireFailedKeepingLastGood(t, cidrs, "processing the response needs too much memory: more than 64 MiB of memory to process")
	})

	t.Run("a CSV of one line of commas is stopped at the memory limit", func(t *testing.T) {
		cidrs := reconcileFromServer(t, serveBody(t, strings.Repeat(",", 5<<20-1), nil),
			ipamv1alpha1.Processing{Format: ipamv1alpha1.CSV},
			CIDRSourceOptions{ProcessingMemoryBytes: 64 << 20})

		requireFailedKeepingLastGood(t, cidrs, "more than 64 MiB of memory to process")
	})

	t.Run("the next source is processed right after a killed one", func(t *testing.T) {
		killed := reconcileFromServer(t, serveBody(t, numbersBody(1100), nil), ipamv1alpha1.Processing{CEL: nestedEqualityCEL},
			CIDRSourceOptions{ProcessingTimeout: time.Second})
		requireFailedKeepingLastGood(t, killed, "took longer than 1s")

		start := time.Now()
		next := reconcileFromServer(t, serveBody(t, `["192.0.2.0/24"]`, nil), ipamv1alpha1.Processing{}, CIDRSourceOptions{})
		assert.Less(t, time.Since(start), 5*time.Second)
		assert.Equal(t, []string{"192.0.2.0/24"}, next.Status.CIDRs)
	})
}

// TestProcessingChildKeepsTheErrors verifies that an error of the child is built again with the
// same text and type, so the condition, the log and the limit reports don't change.
func TestProcessingChildKeepsTheErrors(t *testing.T) {
	cases := map[string]struct {
		err   error
		check func(t *testing.T, rebuilt error)
	}{
		"CEL evaluation, the cause only for the log": {
			err: &celEvalError{cause: errors.New("no such key: secret")},
			check: func(t *testing.T, rebuilt error) {
				var evalErr *celEvalError
				require.ErrorAs(t, rebuilt, &evalErr)
				assert.Equal(t, "no such key: secret", evalErr.cause.Error())
				assert.False(t, evalErr.costLimitExceeded())
			},
		},
		"CEL cost limit": {
			err: &celEvalError{cause: interpreter.EvalCancelledError{Message: "operation cancelled: actual cost limit exceeded", Cause: interpreter.CostLimitExceeded}},
			check: func(t *testing.T, rebuilt error) {
				_, _, tripped := fetchLimitTripped(context.Background(), rebuilt, DefaultCIDRSourceOptions())
				assert.True(t, tripped, "still reported as the cost limit")
			},
		},
		"YAML decode": {
			err: &yamlDecodeError{cause: errors.New("line 1: secret")},
			check: func(t *testing.T, rebuilt error) {
				var decodeErr *yamlDecodeError
				require.ErrorAs(t, rebuilt, &decodeErr)
				assert.Equal(t, "line 1: secret", decodeErr.cause.Error())
			},
		},
		"an empty YAML response": {
			err: &yamlDecodeError{cause: io.EOF},
			check: func(t *testing.T, rebuilt error) {
				var decodeErr *yamlDecodeError
				require.ErrorAs(t, rebuilt, &decodeErr)
				assert.True(t, decodeErr.empty())
			},
		},
		"JSONPath evaluation": {
			err: &jsonPathEvalError{cause: errors.New("map[secret:1] is not array or slice")},
			check: func(t *testing.T, rebuilt error) {
				var pathErr *jsonPathEvalError
				require.ErrorAs(t, rebuilt, &pathErr)
			},
		},
		"too many entries": {
			err:   fmt.Errorf("%w: the source gives 30000, more than 25000", errTooManyEntries),
			check: func(t *testing.T, rebuilt error) { assert.ErrorIs(t, rebuilt, errTooManyEntries) },
		},
		"memory": {
			err: &processingMemoryError{budget: 64 << 20, configured: true, memoryLimit: 256 << 20, responseCap: 5 << 20},
			check: func(t *testing.T, rebuilt error) {
				var mem *processingMemoryError
				require.ErrorAs(t, rebuilt, &mem)
				assert.Equal(t, &processingMemoryError{budget: 64 << 20, configured: true, memoryLimit: 256 << 20, responseCap: 5 << 20}, mem)
			},
		},
		"anything else": {
			err:   errYAMLAlias,
			check: func(t *testing.T, rebuilt error) {},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rebuilt := encodeChildError(tc.err).err()
			assert.Equal(t, tc.err.Error(), rebuilt.Error(), "the same text")
			tc.check(t, rebuilt)
		})
	}
}

// TestProcessingChildThatFails verifies a child that crashes, is killed by something else, or
// writes no result: the fetch fails with a fixed text, and the log has what the child said.
func TestProcessingChildThatFails(t *testing.T) {
	useChild := func(t *testing.T, script string) {
		t.Helper()
		processingChildCommand = func(ctx context.Context) (*exec.Cmd, error) {
			return exec.CommandContext(ctx, "/bin/sh", "-c", "cat >/dev/null; "+script), nil
		}
		t.Cleanup(func() { processingChildCommand = testProcessingChildCommand })
	}
	source := func(t *testing.T) string { return serveBody(t, `["192.0.2.0/24"]`, nil) }

	t.Run("a crash", func(t *testing.T) {
		useChild(t, "echo 'panic: boom' >&2; exit 1")
		logs := captureLogs(t)
		cidrs := reconcileFromServer(t, source(t), ipamv1alpha1.Processing{}, CIDRSourceOptions{})

		requireFailedKeepingLastGood(t, cidrs, "processing the response failed (the details are in the controller log)")
		assert.NotContains(t, cidrs.Status.Conditions[0].Message, "boom")
		assert.Contains(t, logs.String(), "the processing child of the CIDR source failed")
		assert.Contains(t, logs.String(), "panic: boom")
	})

	t.Run("no result", func(t *testing.T) {
		useChild(t, "echo not-json")
		cidrs := reconcileFromServer(t, source(t), ipamv1alpha1.Processing{}, CIDRSourceOptions{})
		requireFailedKeepingLastGood(t, cidrs, "processing the response failed")
	})

	t.Run("killed by a signal, as by the out-of-memory killer", func(t *testing.T) {
		useChild(t, "kill -9 $$")
		logs := captureLogs(t)
		cidrs := reconcileFromServer(t, source(t), ipamv1alpha1.Processing{}, CIDRSourceOptions{})

		requireFailedKeepingLastGood(t, cidrs, "processing the response needs too much memory")
		assert.Contains(t, logs.String(), "most likely by the out-of-memory killer")
	})
}

func TestProcessingChildOptions(t *testing.T) {
	valid := DefaultCIDRSourceOptions()
	require.NoError(t, valid.Validate())
	assert.Equal(t, 30*time.Second, valid.ProcessingTimeout)
	assert.Zero(t, valid.ProcessingMemoryBytes, "the memory guard's budget by default")

	for _, bad := range []CIDRSourceOptions{
		func() CIDRSourceOptions { o := valid; o.ProcessingTimeout = 500 * time.Millisecond; return o }(),
		func() CIDRSourceOptions { o := valid; o.ProcessingTimeout = 11 * time.Minute; return o }(),
		func() CIDRSourceOptions { o := valid; o.ProcessingMemoryBytes = 1 << 20; return o }(),
		func() CIDRSourceOptions { o := valid; o.ProcessingMemoryBytes = -1; return o }(),
	} {
		assert.Error(t, bad.Validate())
	}
	ok := valid
	ok.ProcessingMemoryBytes = 256 << 20
	assert.NoError(t, ok.Validate())
}
