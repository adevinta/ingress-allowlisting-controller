package controllers

import (
	"bytes"
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func githubResponse(body string) *http.Response {
	return &http.Response{
		Header: http.Header{"X-Github-Media-Type": {"github.v3; format=json"}},
		Body:   io.NopCloser(strings.NewReader(body)),
	}
}

// TestGitHubUnwrap verifies what getHTTPResponseBody returns for each shape of a GitHub response.
func TestGitHubUnwrap(t *testing.T) {
	cases := map[string]struct {
		body, want, err string
	}{
		"base64 content":        {body: `{"content":"LSAxLjIuMy40LzMyCg==","encoding":"base64","sha":"x"}`, want: "- 1.2.3.4/32\n"},
		"plain content":         {body: `{"content":"- 1.2.3.4/32"}`, want: "- 1.2.3.4/32"},
		"null encoding":         {body: `{"content":"- 1.2.3.4/32","encoding":null}`, want: "- 1.2.3.4/32"},
		"empty encoding":        {body: `{"content":"- 1.2.3.4/32","encoding":""}`, want: "- 1.2.3.4/32"},
		"no content":            {body: `{"hooks":["192.30.252.0/22"]}`, want: `{"hooks":["192.30.252.0/22"]}`},
		"a list":                {body: `[{"cidr":"10.1.0.0/16"}]`, want: `[{"cidr":"10.1.0.0/16"}]`},
		"not JSON":              {body: "- 10.1.0.0/16\n", want: "- 10.1.0.0/16\n"},
		"content an object":     {body: `{"content":{"secret":"x"}}`, err: "unexpected content type object for message"},
		"content a number":      {body: `{"content":5}`, err: "unexpected content type number for message"},
		"content null":          {body: `{"content":null}`, err: "unexpected content type null for message"},
		"unknown encoding":      {body: `{"content":"x","encoding":"utf-8"}`, err: "unexpected encoding"},
		"encoding not a string": {body: `{"content":"x","encoding":5}`, err: "unexpected encoding"},
		"bad base64":            {body: `{"content":"%%%","encoding":"base64"}`, err: "failed to decode base64 content"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			reader, err := getHTTPResponseBody(githubResponse(tc.body))
			if tc.err != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.err)
				assert.NotContains(t, err.Error(), "secret", "the error never quotes the response")
				return
			}
			require.NoError(t, err)
			got, err := io.ReadAll(reader)
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(got))
		})
	}
}

// TestGitHubUnwrapDecodesOnlyTwoKeys verifies that looking for "content" doesn't build the rest of
// the response. It used to decode all of it into a map before the processing-memory guard existed:
// 5 MiB of tiny values took 228-321 MB, with up to 186 MB held at once.
func TestGitHubUnwrapDecodesOnlyTwoKeys(t *testing.T) {
	for _, item := range []string{"0", "{}", `""`} {
		t.Run(item, func(t *testing.T) {
			var b strings.Builder
			b.WriteString(`{"x":[`)
			for b.Len() < 5<<20-10 {
				b.WriteString(item + ",")
			}
			b.WriteString(item + `]}`)
			body := []byte(b.String())

			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			reader, err := getHTTPResponseBody(&http.Response{
				Header: http.Header{"X-Github-Media-Type": {"github.v3"}},
				Body:   io.NopCloser(bytes.NewReader(body)),
			})
			runtime.ReadMemStats(&after)

			require.NoError(t, err)
			got, _ := io.ReadAll(reader)
			assert.Equal(t, len(body), len(got), "no content: the body is processed as it is")
			// The body itself is read into memory (bounded by the response cap): 5 MiB, plus the
			// buffer growth of io.ReadAll.
			assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(32<<20))
		})
	}
}
