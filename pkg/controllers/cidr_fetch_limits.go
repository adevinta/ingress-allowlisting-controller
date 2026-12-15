package controllers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
	"unicode/utf8"

	"cel.dev/cel-go/interpreter"
	log "github.com/adevinta/go-log-toolkit"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/util"
)

// Guardrails for EXTERNAL (HTTP-fetched) CIDR sources.
//
// The fetch and the processing of its result run inside the single reconcile worker, so one
// source that is slow, enormous, or paired with an expensive CEL expression would otherwise stall
// every allowlist update in the cluster (and a large enough body would OOM the pod). These limits
// turn each of those into an ordinary failed fetch: the object keeps its last-known-good status
// and the reason is reported in its condition. Together with the breadth guard (cidr_breadth.go)
// they are configured through CIDRSourceOptions.
//
// They are robustness guardrails against broken or misbehaving feeds, not a defence against a
// hostile endpoint. The defaults sit above what real feeds need (AWS ip-ranges.json is ~2.7 MB;
// Google's and GitHub's are ~0.1-0.2 MB).
const (
	// defaultFetchTimeout bounds the fetch: connect, headers and reading the body. It cancels the
	// request, so it does not interrupt the processing of a body that is already read: that is
	// bounded by the CEL cost limit, maxDocumentDepth and checkJSONPathCost.
	defaultFetchTimeout = 30 * time.Second

	// defaultMaxResponseBytes caps how much of a response body is read. A larger body is an error
	// — never silently truncated, because a truncated list would quietly drop CIDRs from the
	// allowlist.
	//
	// The cap is what bounds memory: decoding (yaml.v3) and CEL take roughly 25-30x the body size
	// at peak (measured: 2.7 MB AWS feed ~50 MiB heap, 5 MiB body ~200 MiB RSS, 10 MiB ~315 MiB).
	// 5 MiB leaves ~2x headroom over the AWS feed and fits the chart's 256Mi limit. Raising it
	// needs a matching raise of the pod memory limit.
	defaultMaxResponseBytes int64 = 5 << 20 // 5 MiB

	// defaultRetryInterval is how soon a failed fetch is first retried. Without it a failed fetch is
	// only retried on the next watch event or resync (~10h by default), so a short outage of the feed
	// would leave the allowlist stale for hours. A source that keeps failing is retried less and less
	// often, up to maxRetryInterval (see retryAfter).
	defaultRetryInterval = 5 * time.Minute

	// maxRetryInterval is the longest wait between two retries of a source that keeps failing,
	// unless --cidr-source-retry-interval is longer. IP lists rarely change: an hour keeps a broken
	// or slow source from taking a worker every few minutes, and an edit of the object still
	// reconciles it at once.
	maxRetryInterval = time.Hour

	// defaultConcurrentFetches is how many sources of one kind (CIDRs, ClusterCIDRs) are fetched at
	// the same time. With one, a few sources answering just under the fetch timeout delay every
	// other object's update. Only the waiting is parallel: decoding a response, JSONPath and CEL run
	// one at a time (processingLock), so the processing-memory guard's budget stays right.
	defaultConcurrentFetches = 4

	// defaultProcessingTimeout bounds processing one response in the processing child: decoding,
	// the GitHub unwrap, CEL or JSONPath. Real feeds take well under a second (a CEL map over
	// 100,000 entries takes 84 ms), a few seconds at the chart's 100m CPU. See
	// cidr_processing_child.go.
	defaultProcessingTimeout = 30 * time.Second

	// maxProcessingTimeout bounds --cidr-source-processing-timeout: responses are processed one at
	// a time, so this is how long one source may make all the others wait.
	maxProcessingTimeout = 10 * time.Minute

	// maxConcurrentFetches bounds --cidr-source-concurrent-fetches: each fetch can hold one response
	// of up to the size cap in memory while it waits for its turn to be processed.
	maxConcurrentFetches = 64

	// defaultCELCostLimit caps the estimated cost of one CEL evaluation (roughly: operations
	// performed). The documented AWS filter+map over a ~10,000-prefix feed costs about 130,000, so
	// this leaves ~7x headroom. An adversarial nested comprehension is aborted after well under a
	// second; at 10x this value the same expression ran for ~8s before being stopped.
	defaultCELCostLimit uint64 = 1_000_000

	// defaultMaxEntries caps the distinct CIDRs one remote source may give. The size cap bounds
	// bytes, not entries: 1 MB of "- a.b.c.d" lines is ~100k CIDRs, and a status that large is
	// refused by the API server (~1.5 MiB per object), so every update of the object would fail.
	// The largest real feed, the whole AWS ip-ranges.json, has ~18,000 (IPv4 and IPv6), and with
	// --cidr-source-apply-delay status.pending can hold as many again: 25,000 keeps both under
	// ~1.25 MB.
	defaultMaxEntries = 25_000
)

// CIDRSourceOptions configures the guardrails applied to CIDRs fetched from a remote source
// (spec.cidrsSource.location.uri). None of them apply to inline spec.cidrs.
//
// In a CIDRReconciler a zero field means "use the default", so the zero value is valid. Values
// coming from user input (flags) should go through Validate, which rejects zero and negative
// values instead of silently replacing them.
type CIDRSourceOptions struct {
	// MinMaskIPv4 / MinMaskIPv6 are the widest mask an externally-fetched prefix may use.
	MinMaskIPv4 int
	MinMaskIPv6 int
	// FetchTimeout bounds connecting and reading the response; see defaultFetchTimeout.
	FetchTimeout time.Duration
	// MaxResponseBytes caps the response body; a larger body fails the fetch.
	MaxResponseBytes int64
	// CELCostLimit caps the estimated cost of one CEL evaluation.
	CELCostLimit uint64
	// MaxEntries caps the distinct CIDRs of one fetch; more fail it.
	MaxEntries int
	// JSONPathRecursiveDescents is how many recursive descents (..) a jsonPath expression may use,
	// at most maxJSONPathRecursiveDescents. 0, the default, refuses them: client-go's .. walks
	// every byte of every string, about 150 bytes of memory per byte of string in the response.
	JSONPathRecursiveDescents int
	// RetryInterval is how soon a failed fetch is first retried. A source that keeps failing is
	// retried after as long as it has been failing, up to maxRetryInterval (see retryAfter).
	RetryInterval time.Duration
	// ConcurrentFetches is how many sources of one kind are fetched at the same time; see
	// defaultConcurrentFetches.
	ConcurrentFetches int
	// ProcessingTimeout is how long the processing child may take for one response before it is
	// killed; see defaultProcessingTimeout.
	ProcessingTimeout time.Duration
	// ProcessingMemoryBytes is how much memory the processing child may use for one response
	// before it stops. 0, the default, uses the memory guard's budget (processingMemoryBudget):
	// 30x the size cap, or half of the memory still free, whichever is smaller.
	ProcessingMemoryBytes int64
	// ApplyDelay is how long a CIDR new to a remote source waits in status.pending before it is
	// used. CIDRs the source removes are never delayed. 0, the default, uses new CIDRs right away.
	// See cidr_apply_delay.go.
	ApplyDelay time.Duration
	// Allowlist restricts which origins a remote source may be fetched from. Entries are
	// `scheme://host[:port]` (bare `host[:port]` means https), matched exactly after parsing.
	// Empty means any host is allowed. See cidr_source_access.go.
	Allowlist []string
	// AllowPrivateDestinations permits connections to loopback, link-local (incl. cloud metadata),
	// private and other non-public addresses. The zero value (false) keeps the guard ON.
	AllowPrivateDestinations bool
	// AllowInsecureHTTP permits plain http sources and http allowlist entries. The zero value
	// (false) allows https only. See cidr_source_access.go.
	AllowInsecureHTTP bool
	// ClusterHeadersNamespace is the only namespace the headersFrom of a ClusterCIDRs may read
	// Secrets and ConfigMaps from. Empty: a ClusterCIDRs can't use headersFrom. A CIDRs object
	// always reads from its own namespace.
	ClusterHeadersNamespace string
}

// DefaultCIDRSourceOptions returns the defaults used when nothing is configured.
func DefaultCIDRSourceOptions() CIDRSourceOptions {
	return CIDRSourceOptions{
		MinMaskIPv4:      defaultMinMaskIPv4,
		MinMaskIPv6:      defaultMinMaskIPv6,
		FetchTimeout:     defaultFetchTimeout,
		MaxResponseBytes: defaultMaxResponseBytes,
		CELCostLimit:     defaultCELCostLimit,
		MaxEntries:       defaultMaxEntries,
		RetryInterval:    defaultRetryInterval,

		ConcurrentFetches: defaultConcurrentFetches,
		ProcessingTimeout: defaultProcessingTimeout,
	}
}

// withDefaults replaces every unset (zero) field with its default.
func (o CIDRSourceOptions) withDefaults() CIDRSourceOptions {
	d := DefaultCIDRSourceOptions()
	if o.MinMaskIPv4 == 0 {
		o.MinMaskIPv4 = d.MinMaskIPv4
	}
	if o.MinMaskIPv6 == 0 {
		o.MinMaskIPv6 = d.MinMaskIPv6
	}
	if o.FetchTimeout == 0 {
		o.FetchTimeout = d.FetchTimeout
	}
	if o.MaxResponseBytes == 0 {
		o.MaxResponseBytes = d.MaxResponseBytes
	}
	if o.CELCostLimit == 0 {
		o.CELCostLimit = d.CELCostLimit
	}
	if o.MaxEntries == 0 {
		o.MaxEntries = d.MaxEntries
	}
	if o.RetryInterval == 0 {
		o.RetryInterval = d.RetryInterval
	}
	if o.ConcurrentFetches == 0 {
		o.ConcurrentFetches = d.ConcurrentFetches
	}
	if o.ProcessingTimeout == 0 {
		o.ProcessingTimeout = d.ProcessingTimeout
	}
	return o
}

// Validate rejects values that are out of range. Zero is rejected too: it is not a way to switch
// a protection off, and silently treating it as "default" would hide a typo from the operator.
func (o CIDRSourceOptions) Validate() error {
	var errs []error
	if o.MinMaskIPv4 < 1 || o.MinMaskIPv4 > 32 {
		errs = append(errs, fmt.Errorf("min-mask-ipv4 must be between 1 and 32, got %d", o.MinMaskIPv4))
	}
	if o.MinMaskIPv6 < 1 || o.MinMaskIPv6 > 128 {
		errs = append(errs, fmt.Errorf("min-mask-ipv6 must be between 1 and 128, got %d", o.MinMaskIPv6))
	}
	if o.FetchTimeout <= 0 {
		errs = append(errs, fmt.Errorf("fetch-timeout must be positive, got %s", o.FetchTimeout))
	}
	if o.MaxResponseBytes <= 0 {
		errs = append(errs, fmt.Errorf("max-response-bytes must be positive, got %d", o.MaxResponseBytes))
	}
	if o.CELCostLimit == 0 {
		errs = append(errs, errors.New("cel-cost-limit must be positive, got 0"))
	}
	if o.MaxEntries <= 0 {
		errs = append(errs, fmt.Errorf("max-entries must be positive, got %d", o.MaxEntries))
	}
	if o.JSONPathRecursiveDescents < 0 || o.JSONPathRecursiveDescents > maxJSONPathRecursiveDescents {
		errs = append(errs, fmt.Errorf("jsonpath-recursive-descents must be between 0 and %d, got %d", maxJSONPathRecursiveDescents, o.JSONPathRecursiveDescents))
	}
	if o.RetryInterval <= 0 {
		errs = append(errs, fmt.Errorf("retry-interval must be positive, got %s", o.RetryInterval))
	}
	if o.ProcessingTimeout < time.Second || o.ProcessingTimeout > maxProcessingTimeout {
		errs = append(errs, fmt.Errorf("processing-timeout must be between 1s and %s, got %s", maxProcessingTimeout, o.ProcessingTimeout))
	}
	if o.ProcessingMemoryBytes != 0 && o.ProcessingMemoryBytes < minProcessingMemoryBudget {
		errs = append(errs, fmt.Errorf("processing-memory-bytes must be 0 (the memory guard's budget) or at least %d (16 MiB), got %d", minProcessingMemoryBudget, o.ProcessingMemoryBytes))
	}
	if o.ConcurrentFetches < 1 || o.ConcurrentFetches > maxConcurrentFetches {
		errs = append(errs, fmt.Errorf("concurrent-fetches must be between 1 and %d, got %d", maxConcurrentFetches, o.ConcurrentFetches))
	}
	if o.ApplyDelay < 0 {
		errs = append(errs, fmt.Errorf("apply-delay must not be negative, got %s", o.ApplyDelay))
	}
	origins, err := parseAllowlist(o.Allowlist)
	if err != nil {
		errs = append(errs, fmt.Errorf("allowlist: %w", err))
	}
	// An http entry can't match without it: refusing it here says so, instead of the entry
	// silently allowing nothing.
	for _, origin := range origins {
		if origin.scheme == "http" && !o.AllowInsecureHTTP {
			errs = append(errs, fmt.Errorf("allowlist: %s is plain http, which needs --cidr-source-allow-insecure-http (a bare host means https)", origin))
		}
	}
	return errors.Join(errs...)
}

var errResponseTooLarge = errors.New("response body too large")

var errTooManyEntries = errors.New("too many CIDRs")

// checkEntryCount fails a fetch that gives more distinct CIDRs than the limit. cidrs are already
// normalized, so "1.2.3.4" and "1.2.3.4/32" count once.
func checkEntryCount(cidrs []string, limit int) error {
	if len(cidrs) <= limit {
		return nil
	}
	if n := len(util.DedupSorted(cidrs)); n > limit {
		return fmt.Errorf("%w: the source gives %d, more than %d. Use a CEL expression that selects fewer, or ask the cluster admin", errTooManyEntries, n, limit)
	}
	return nil
}

// cappedBody reads from an HTTP response body but fails once more than limit bytes are seen.
//
// It records the overflow in a flag instead of relying on the error propagating through the
// parser: some decoders (yaml.v3) flatten read errors into plain strings, and a decoder could in
// principle stop early with a partial document. Callers must check exceeded() after processing,
// whatever the parser returned, so a truncated input can never be accepted as a complete one.
type cappedBody struct {
	rc        io.ReadCloser
	limit     int64
	remaining int64
	read      int64
	over      bool
}

func newCappedBody(rc io.ReadCloser, limit int64) *cappedBody {
	return &cappedBody{rc: rc, limit: limit, remaining: limit}
}

func (c *cappedBody) Read(p []byte) (int, error) {
	if c.over {
		return 0, errResponseTooLarge
	}
	if len(p) == 0 {
		return 0, nil
	}
	// Read at most one byte past the limit: that extra byte is what proves the body is too large.
	if int64(len(p)) > c.remaining+1 {
		p = p[:c.remaining+1]
	}
	n, err := c.rc.Read(p)
	c.remaining -= int64(n)
	if c.remaining < 0 {
		c.over = true
		c.read = c.limit
		return n - 1, errResponseTooLarge // hand back only the bytes within the limit
	}
	c.read += int64(n)
	return n, err
}

func (c *cappedBody) Close() error { return c.rc.Close() }

// bytesRead is how much of the body was handed to the parser.
func (c *cappedBody) bytesRead() int64 { return c.read }

// exceeded returns an error if the body was larger than the limit.
func (c *cappedBody) exceeded() error {
	if !c.over {
		return nil
	}
	return fmt.Errorf("%w: more than %d bytes", errResponseTooLarge, c.limit)
}

// fetchLimitTripped reports which guardrail, if any, made a fetch fail, together with the
// configured value that was exceeded, so operators can see both in the log.
//
// fetchCtx must be the context carrying the fetch deadline. Each limit is recognised by its own
// typed signal rather than by message text, because the parsers wrap and sometimes flatten errors.
func fetchLimitTripped(fetchCtx context.Context, err error, opts CIDRSourceOptions) (limit string, configured any, ok bool) {
	var cancelled interpreter.EvalCancelledError
	var overBudget *processingMemoryError
	switch {
	case errors.Is(err, errResponseTooLarge):
		return "max-response-bytes", opts.MaxResponseBytes, true
	case errors.Is(err, errTooManyEntries):
		return "max-entries", opts.MaxEntries, true
	case errors.As(err, &overBudget):
		return "processing-memory", overBudget.budget, true
	case errors.As(err, &cancelled) && cancelled.Cause == interpreter.CostLimitExceeded:
		return "cel-cost-limit", opts.CELCostLimit, true
	case errors.Is(err, errProcessingTimeout):
		return "processing-timeout", opts.ProcessingTimeout.String(), true
	case errors.Is(fetchCtx.Err(), context.DeadlineExceeded):
		return "fetch-timeout", opts.FetchTimeout.String(), true
	}
	return "", nil, false
}

// LogEffective logs the guardrails in force, and warns about the permissive settings. Call it once
// at startup, so an operator can always see what a running controller is enforcing.
func (o CIDRSourceOptions) LogEffective() {
	setupLog.WithFields(map[string]interface{}{
		"minMaskIPv4":               o.MinMaskIPv4,
		"minMaskIPv6":               o.MinMaskIPv6,
		"fetchTimeout":              o.FetchTimeout.String(),
		"maxResponseBytes":          o.MaxResponseBytes,
		"celCostLimit":              o.CELCostLimit,
		"maxEntries":                o.MaxEntries,
		"jsonPathRecursiveDescents": o.JSONPathRecursiveDescents,
		"retryInterval":             o.RetryInterval.String(),
		"concurrentFetches":         o.ConcurrentFetches,
		"processingTimeout":         o.ProcessingTimeout.String(),
		"processingMemoryBytes":     o.ProcessingMemoryBytes,
		"applyDelay":                o.ApplyDelay.String(),
		"allowlist":                 o.Allowlist,
		"allowPrivateDestinations":  o.AllowPrivateDestinations,
		"allowInsecureHTTP":         o.AllowInsecureHTTP,
		"clusterHeadersNamespace":   o.ClusterHeadersNamespace,
	}).Info("remote CIDR source guardrails")
	o.warnIfPermissive()
	warnIfNoMemoryLimit()
}

// reportLimitTripped logs a failed fetch that was caused by one of the limits, naming the limit
// and the value that was exceeded, and reports whether it was one. fields identify the source.
// The error itself is still returned to the caller, which records it in the object's condition.
func reportLimitTripped(logCtx, fetchCtx context.Context, err error, opts CIDRSourceOptions, fields map[string]interface{}) bool {
	limit, configured, tripped := fetchLimitTripped(fetchCtx, err, opts)
	if !tripped {
		return false
	}
	logger := log.DefaultLogger.WithContext(logCtx).
		WithFields(fields).
		WithField("limit", limit).
		WithField("configured", configured)
	message := "; rejecting external CIDR source: limit exceeded, keeping last-known-good allowlist"
	var overBudget *processingMemoryError
	if errors.As(err, &overBudget) {
		// For the admin, who reads this log: what to change. The condition tells the person who
		// wrote the object to use a smaller source or to ask the admin.
		logger = logger.
			WithField("memoryLimit", overBudget.memoryLimitText()).
			WithField("maxResponseBytes", overBudget.responseCap)
		message = "; rejecting external CIDR source: " + overBudget.adminHint() + ", keeping last-known-good allowlist"
	}
	logger.Error(err, message)
	return true
}

// logResponseFailure logs why the response of a source could not be fetched or processed, with the
// details that the UpToDate condition leaves out (see fetchTransportError, celEvalError,
// yamlDecodeError and jsonPathEvalError):
// they can quote the response, so the log of the controller is where they go, not the object.
// fields identify the source. A cost limit and an empty response are not logged here: the first is
// logged by reportLimitTripped, with the configured value, and the condition already says both.
// Compile and parse errors are in the condition too.
func logResponseFailure(logCtx context.Context, fields map[string]interface{}, err error) {
	var evalErr *celEvalError
	var decodeErr *yamlDecodeError
	var pathErr *jsonPathEvalError
	var transportErr *fetchTransportError
	var childErr *processingChildError
	var what string
	var cause error
	switch {
	case errors.As(err, &evalErr) && !evalErr.costLimitExceeded():
		what, cause = "the CEL expression failed on the response of the CIDR source", evalErr.cause
	case errors.As(err, &decodeErr) && !decodeErr.empty():
		what, cause = "decoding the response of the CIDR source failed", decodeErr.cause
	case errors.As(err, &pathErr):
		what, cause = "the JSONPath expression failed on the response of the CIDR source", pathErr.cause
	case errors.As(err, &transportErr):
		what, cause = "the request to the CIDR source failed", transportErr.cause
	case errors.As(err, &childErr):
		what, cause = "the processing child of the CIDR source failed", errors.New(childErr.detail)
	default:
		return
	}
	log.DefaultLogger.WithContext(logCtx).
		WithFields(fields).
		Warnf("%s (the UpToDate condition doesn't show the details, as they can quote the response): %s", what, cutLogged(cause.Error()))
}

// maxLoggedCauseBytes is how much of a failure's cause logResponseFailure writes. A cause can quote the
// response, such as a JSONPath filter printing a whole map, and one log line shouldn't hold megabytes.
const maxLoggedCauseBytes = 2 << 10

// cutLogged returns s cut to maxLoggedCauseBytes, saying how much was left out. It cuts at a rune
// boundary, so the line stays valid UTF-8.
func cutLogged(s string) string {
	if len(s) <= maxLoggedCauseBytes {
		return s
	}
	cut := maxLoggedCauseBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return fmt.Sprintf("%s... (%d more bytes left out)", s[:cut], len(s)-cut)
}

// logFetchCompleted records, at debug level, what one successful fetch cost.
func logFetchCompleted(logCtx context.Context, fields map[string]interface{}, body *cappedBody, elapsed, processing time.Duration, entries int) {
	log.DefaultLogger.WithContext(logCtx).
		WithFields(fields).
		WithField("bytes", body.bytesRead()).
		WithField("elapsed", elapsed.String()).
		WithField("processing", processing.String()).
		WithField("entries", entries).
		Debug("fetched external CIDR source")
}
