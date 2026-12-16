package controllers

// Processing a response runs in a child process: the controller starts its own binary as
// `<binary> process-source`, writes the response to its stdin and reads the CIDRs from its stdout.
//
// Go can't stop running code from outside: a timeout only works if the code looks at it, and
// cel-go's ==, client-go's JSONPath and encoding/csv don't. A goroutine left running keeps its CPU
// and its memory, and every retry would start another one. A process can be stopped: when the
// controller kills it, the operating system takes back all its CPU and memory, whatever it was
// doing. So whatever a source and its expression do, they get one slot:
//
//   - time: the controller kills the child after --cidr-source-processing-timeout;
//   - memory: the child exits once it uses more than its budget (watchMemory). On Linux it also
//     gets a hard limit (limitChildData): past it the Go runtime can't get more memory and the
//     child stops, before the container runs out. That matters on cgroup v2, where the kernel's
//     out-of-memory killer stops every process of the container, the controller too.
//
// The child does no network and no API calls: the controller fetches, caps and reads the body,
// and does everything after (the breadth check, the status). Inside the child, only the CEL cost
// limit and the entry cap apply: the first stops most expensive expressions in milliseconds, the
// second protects the status. Everything else an expression or a response can do costs at most
// the child's time and memory.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"cel.dev/cel-go/interpreter"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/util"
)

// ProcessingChildArg is the first argument that makes the binary run as a processing child
// (RunProcessingChild) instead of the controller.
const ProcessingChildArg = "process-source"

const (
	// childExitBadRequest is the exit code of a child that could not read its request.
	childExitBadRequest = 2
	// childExitMemory is the exit code of a child that used more than its memory budget.
	childExitMemory = 3
	// childExitRuntime is the exit code of a Go program stopped by a fatal runtime error, such as
	// running out of memory at its RLIMIT_DATA (see limitChildData and childOutOfMemory).
	childExitRuntime = 2

	// memoryWatchInterval is how often the child looks at its memory. Even a fast allocation
	// (3 GB/s) gets only some tens of MiB past the budget before it is seen.
	memoryWatchInterval = 10 * time.Millisecond

	// childMaxProcs is the child's GOMAXPROCS (see RunProcessingChild).
	childMaxProcs = 2

	// maxChildStderrBytes is how much of the child's stderr is kept for the log: a crash prints a
	// Go stack, which is enough to see where.
	maxChildStderrBytes = 16 << 10
)

// processingChildCommand returns the command that runs a processing child. Tests replace it, as a
// test binary runs its tests unless told otherwise.
var processingChildCommand = func(ctx context.Context) (*exec.Cmd, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("finding the controller's binary for the processing child: %w", err)
	}
	return exec.CommandContext(ctx, exe, ProcessingChildArg), nil
}

// processingRequest is the first line of the child's stdin, as JSON. The response body follows.
type processingRequest struct {
	Processing ipamv1alpha1.Processing `json:"processing"`
	// GitHubMediaType is the x-github-media-type header of the response, for getHTTPResponseBody.
	GitHubMediaType string `json:"githubMediaType,omitempty"`
	CELCostLimit    uint64 `json:"celCostLimit"`
	MaxEntries      int    `json:"maxEntries"`
	// MemoryBudget is how much the child may use; see memoryBudgetFor.
	MemoryBudget uint64 `json:"memoryBudget"`
}

// processingResult is what the child writes to its stdout, as JSON.
type processingResult struct {
	CIDRs   []string    `json:"cidrs,omitempty"`
	Dropped int         `json:"dropped,omitempty"`
	Error   *childError `json:"error,omitempty"`
}

// childError carries an error of the child to the controller, which builds it again with the
// same text (Message) and the same type, so the condition, the log and the limit reports are
// what they are without a child.
type childError struct {
	Kind    string `json:"kind"`
	Message string `json:"message"`
	// Cause is what only the log may show: the cause of a CEL, YAML or JSONPath error can quote
	// the response.
	Cause string `json:"cause,omitempty"`
}

const (
	childErrorPlain        = "plain"
	childErrorCELEval      = "cel-eval"
	childErrorCELCost      = "cel-cost"
	childErrorYAMLDecode   = "yaml-decode"
	childErrorYAMLEmpty    = "yaml-empty"
	childErrorJSONPathEval = "jsonpath-eval"
	childErrorEntries      = "entries"
)

func encodeChildError(err error) *childError {
	ce := &childError{Kind: childErrorPlain, Message: err.Error()}
	var evalErr *celEvalError
	var decodeErr *yamlDecodeError
	var pathErr *jsonPathEvalError
	switch {
	case errors.As(err, &evalErr):
		var cancelled interpreter.EvalCancelledError
		if errors.As(evalErr.cause, &cancelled) && cancelled.Cause == interpreter.CostLimitExceeded {
			ce.Kind, ce.Cause = childErrorCELCost, cancelled.Message
		} else {
			ce.Kind, ce.Cause = childErrorCELEval, evalErr.cause.Error()
		}
	case errors.As(err, &decodeErr):
		if decodeErr.empty() {
			ce.Kind = childErrorYAMLEmpty
		} else {
			ce.Kind, ce.Cause = childErrorYAMLDecode, decodeErr.cause.Error()
		}
	case errors.As(err, &pathErr):
		ce.Kind, ce.Cause = childErrorJSONPathEval, pathErr.cause.Error()
	case errors.Is(err, errTooManyEntries):
		ce.Kind = childErrorEntries
	}
	return ce
}

// rebuiltError is an error of the child, built again: the same text, and the same type underneath
// for errors.As and errors.Is.
type rebuiltError struct {
	message string
	inner   error
}

func (e *rebuiltError) Error() string { return e.message }
func (e *rebuiltError) Unwrap() error { return e.inner }

func (ce *childError) err() error {
	var inner error
	switch ce.Kind {
	case childErrorCELCost:
		inner = &celEvalError{cause: interpreter.EvalCancelledError{Message: ce.Cause, Cause: interpreter.CostLimitExceeded}}
	case childErrorCELEval:
		inner = &celEvalError{cause: errors.New(ce.Cause)}
	case childErrorYAMLEmpty:
		inner = &yamlDecodeError{cause: io.EOF}
	case childErrorYAMLDecode:
		inner = &yamlDecodeError{cause: errors.New(ce.Cause)}
	case childErrorJSONPathEval:
		inner = &jsonPathEvalError{cause: errors.New(ce.Cause)}
	case childErrorEntries:
		inner = errTooManyEntries
	default:
		return errors.New(ce.Message)
	}
	return &rebuiltError{message: ce.Message, inner: inner}
}

// RunProcessingChild is the processing child: it reads a processingRequest and the response body
// from stdin, processes them, and writes a processingResult to stdout. It returns the exit code.
func RunProcessingChild(stdin io.Reader, stdout io.Writer) int {
	raiseOOMScore()
	in := bufio.NewReaderSize(stdin, 64<<10)
	line, err := in.ReadBytes('\n')
	var req processingRequest
	if err == nil {
		err = json.Unmarshal(line, &req)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "reading the processing request: %v\n", err)
		return childExitBadRequest
	}
	stop := watchMemory(req.MemoryBudget, func() { os.Exit(childExitMemory) })
	defer stop()
	// One goroutine processes the response. Fewer Ps start fewer threads, which bounds the room the
	// hard limit leaves for their stacks in a cgo build (threadStackRoom).
	runtime.GOMAXPROCS(childMaxProcs)
	limitChildData(req.MemoryBudget)

	if err := json.NewEncoder(stdout).Encode(processInChild(in, req)); err != nil {
		fmt.Fprintf(os.Stderr, "writing the processing result: %v\n", err)
		return 1
	}
	return 0
}

// processInChild is what the controller did itself before there was a child.
func processInChild(body io.Reader, req processingRequest) processingResult {
	resp := &http.Response{Header: http.Header{}, Body: io.NopCloser(body)}
	if req.GitHubMediaType != "" {
		resp.Header.Set("x-github-media-type", req.GitHubMediaType)
	}
	unwrapped, err := getHTTPResponseBody(resp)
	if err != nil {
		return processingResult{Error: encodeChildError(err)}
	}
	values, err := applyProcessorWithCostLimit(unwrapped, req.Processing, req.CELCostLimit)
	if err != nil {
		return processingResult{Error: encodeChildError(err)}
	}
	// Only CIDRs and IPs reach the status; see normalizeExternalCIDRs.
	cidrs, dropped := normalizeExternalCIDRs(values)
	if err := checkEntryCount(cidrs, req.MaxEntries); err != nil {
		return processingResult{Error: encodeChildError(err)}
	}
	if len(cidrs) > req.MaxEntries {
		// More values than the cap, but no more distinct ones: send only those, so the result
		// stays as small as the cap.
		cidrs = util.DedupSorted(cidrs)
	}
	return processingResult{CIDRs: cidrs, Dropped: dropped}
}

// raiseOOMScore asks Linux to pick this process first when the container runs out of memory. On
// cgroup v1, or with the kubelet's singleProcessOOMKill, that kills the child and not the
// controller; on cgroup v2 the kubelet otherwise stops the whole container, which limitChildData
// is there to prevent. Raising it needs no privilege. Elsewhere (and if /proc is not writable) it
// does nothing.
func raiseOOMScore() {
	_ = os.WriteFile("/proc/self/oom_score_adj", []byte("1000"), 0)
}

// processMemoryBytes is the memory the Go runtime has from the operating system and still uses:
// what it mapped, less what it gave back.
func processMemoryBytes() uint64 {
	total := readHeapMetric("/memory/classes/total:bytes")
	released := readHeapMetric("/memory/classes/heap/released:bytes")
	if released > total {
		return 0
	}
	return total - released
}

// watchMemory calls exceeded once the process uses more than budget above what it used when the
// watch started, and sets the Go memory limit to the budget so the GC works hard before that.
// What the runtime holds includes some garbage and free spans, so the watch allows a quarter more
// than the budget; on Linux the hard limit (limitChildData) stops whatever grows faster than the
// watch looks. It returns a function that stops the watch.
func watchMemory(budget uint64, exceeded func()) (stop func()) {
	if budget == 0 {
		return func() {}
	}
	base := processMemoryBytes()
	debug.SetMemoryLimit(int64(base + budget))
	limit := base + budget + budget/4
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(memoryWatchInterval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if processMemoryBytes() > limit {
					exceeded()
					return
				}
			}
		}
	}()
	return func() { close(done) }
}

// childOutOfMemory says a child that stopped with a fatal runtime error (exit code 2) ran out of
// memory at its hard limit (limitChildData). The runtime says so in several ways ("out of
// memory", "cannot allocate memory", "out of memory allocating heap arena metadata"), and now and
// then crashes with a SIGSEGV of its own where a mapping it needed was refused. That one starts
// with "SIGSEGV: segmentation violation"; a nil pointer in Go code is a panic instead
// ("panic: runtime error: ..."), and still counts as a crash.
//
// The limit also counts the stacks of new threads: a thread the runtime can't start is the same
// limit. Built with cgo, which go test is on Linux with a C compiler, the C library starts them
// and the runtime aborts with "runtime/cgo: pthread_create failed"; without cgo, as the image is
// built, with "failed to create new OS thread".
func childOutOfMemory(stderr string) bool {
	return strings.Contains(stderr, "out of memory") ||
		strings.Contains(stderr, "cannot allocate memory") ||
		strings.Contains(stderr, "pthread_create failed") ||
		strings.Contains(stderr, "failed to create new OS thread") ||
		strings.HasPrefix(stderr, "SIGSEGV: segmentation violation")
}

// errProcessingTimeout is a response whose processing took longer than the processing timeout.
var errProcessingTimeout = errors.New("processing the response took too long")

// processingTimeoutError is the error of a child killed at the processing timeout. Its text goes
// into the UpToDate condition: it names the limit and what the author can do.
type processingTimeoutError struct {
	timeout time.Duration
}

func (e *processingTimeoutError) Error() string {
	return fmt.Sprintf("processing the response took longer than %s: the expression may be too complex for this response. Simplify it, or ask the cluster admin", e.timeout)
}

func (e *processingTimeoutError) Unwrap() error { return errProcessingTimeout }

// processingChildError is a child that failed in a way it couldn't report: it crashed, was killed
// by something else than the controller, or wrote no result. The condition says only that, as
// stderr can hold anything; the log has stderr (logResponseFailure).
type processingChildError struct {
	detail string
}

func (e *processingChildError) Error() string {
	return "processing the response failed (the details are in the controller log)"
}

// boundedBuffer keeps the first max bytes written to it, and remembers that there was more.
type boundedBuffer struct {
	buf      bytes.Buffer
	max      int
	overflow bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.buf.Len(); room < len(p) {
		b.overflow = true
		if room > 0 {
			b.buf.Write(p[:room])
		}
		return len(p), nil
	}
	return b.buf.Write(p)
}

// memoryBudgetFor is the memory budget of a child: --cidr-source-processing-memory-bytes when it
// is set, otherwise the default processing budget, worked out here, where the controller's own memory
// is known.
func memoryBudgetFor(opts CIDRSourceOptions) (budget uint64, limitedByMemory, configured bool) {
	if opts.ProcessingMemoryBytes > 0 {
		return uint64(opts.ProcessingMemoryBytes), false, true
	}
	budget, limitedByMemory = processingMemoryBudget(opts.MaxResponseBytes)
	return budget, limitedByMemory, false
}

// processInChildProcess runs a processing child on body, and returns what it found: the CIDRs and
// how many values were dropped, or the error, built again as it was in the child. ctx bounds it
// too, but the processing timeout is counted from here, not from the fetch.
func processInChildProcess(ctx context.Context, body []byte, githubMediaType string, processing ipamv1alpha1.Processing, opts CIDRSourceOptions) (cidrs []string, dropped int, err error) {
	budget, limitedByMemory, configured := memoryBudgetFor(opts)
	req := processingRequest{
		Processing:      processing,
		GitHubMediaType: githubMediaType,
		CELCostLimit:    opts.CELCostLimit,
		MaxEntries:      opts.MaxEntries,
		MemoryBudget:    budget,
	}
	memoryLimit := currentMemoryLimit()
	header, err := json.Marshal(req)
	if err != nil {
		return nil, 0, err
	}

	childCtx, cancel := context.WithTimeout(ctx, opts.ProcessingTimeout)
	defer cancel()
	cmd, err := processingChildCommand(childCtx)
	if err != nil {
		return nil, 0, &processingChildError{detail: err.Error()}
	}
	cmd.Stdin = io.MultiReader(bytes.NewReader(header), bytes.NewReader([]byte("\n")), bytes.NewReader(body))
	// The result holds at most MaxEntries CIDRs (processInChild), each well under 64 bytes.
	stdout := &boundedBuffer{max: opts.MaxEntries*64 + 1<<20}
	stderr := &boundedBuffer{max: maxChildStderrBytes}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	// Once killed, don't wait for the pipes longer than this.
	cmd.WaitDelay = time.Second
	runErr := cmd.Run()

	if ctx.Err() != nil {
		return nil, 0, ctx.Err()
	}
	if errors.Is(childCtx.Err(), context.DeadlineExceeded) {
		return nil, 0, &processingTimeoutError{timeout: opts.ProcessingTimeout}
	}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		switch exitErr.ExitCode() {
		case childExitMemory:
			return nil, 0, &processingMemoryError{budget: budget, limitedByMemory: limitedByMemory, configured: configured, memoryLimit: memoryLimit, responseCap: opts.MaxResponseBytes}
		case childExitRuntime:
			if childOutOfMemory(stderr.buf.String()) {
				return nil, 0, &processingMemoryError{budget: budget, limitedByMemory: limitedByMemory, configured: configured, memoryLimit: memoryLimit, responseCap: opts.MaxResponseBytes}
			}
		case -1:
			// Killed by a signal, and not by us: in a container that is the out-of-memory killer,
			// which picks the child first where it picks a single process (raiseOOMScore).
			return nil, 0, &processingMemoryError{budget: budget, limitedByMemory: limitedByMemory, configured: configured, memoryLimit: memoryLimit, responseCap: opts.MaxResponseBytes, killed: true}
		}
	}
	if runErr != nil {
		return nil, 0, &processingChildError{detail: fmt.Sprintf("%v: %s", runErr, stderr.buf.String())}
	}
	if stdout.overflow {
		return nil, 0, &processingChildError{detail: "the result is larger than the entry cap allows"}
	}
	var result processingResult
	if err := json.Unmarshal(stdout.buf.Bytes(), &result); err != nil {
		return nil, 0, &processingChildError{detail: fmt.Sprintf("reading the result: %v: %s", err, stderr.buf.String())}
	}
	if result.Error != nil {
		return nil, 0, result.Error.err()
	}
	return result.CIDRs, result.Dropped, nil
}
