package controllers

import (
	"errors"
	"fmt"
	"math"
	"runtime/debug"
	"runtime/metrics"
)

// The memory budget of processing one response.
//
// The size cap (--cidr-source-max-response-bytes) bounds the bytes of a response, not what it costs
// to process: decoding alone is about 13x the body for a real feed (AWS ip-ranges.json), and 70-110x
// for a body of many tiny values, and an expression can make much more of it. Each response is
// processed in a child process (see cidr_processing_child.go), which is stopped when it uses more
// than this budget, so the controller itself is never killed by a source. The budget is
// --cidr-source-processing-memory-bytes when set, or else the smaller of
//
//   - processingMemoryFactor times the size cap, and
//   - half of the memory still free under the Go memory limit (GOMEMLIMIT, which the chart sets
//     from the container's limit): so the child fits the pod.
const (
	// processingMemoryFactor is how many times the size cap processing a response may use.
	processingMemoryFactor = 30

	// minProcessingMemoryBudget is the smallest budget: a small feed must keep working when the
	// memory is nearly used up, as it needs a few MiB.
	minProcessingMemoryBudget = 16 << 20
)

var errProcessingMemory = errors.New("processing the response needs too much memory")

// processingMemoryError is the error of a response that needed more than its memory budget.
//
// Its text goes into the UpToDate condition, which is read by whoever wrote the object: it says
// what that person can do (a smaller source) and that the cluster admin can change the rest. The
// admin reads the log, which has what to change and the numbers (see reportLimitTripped): the
// fields below are for it.
type processingMemoryError struct {
	budget uint64
	// limitedByMemory says the budget is what the memory limit leaves (more memory raises it),
	// not 30 times the size cap (a higher --cidr-source-max-response-bytes raises it).
	limitedByMemory bool
	// configured says the budget is --cidr-source-processing-memory-bytes.
	configured bool
	// killed says the processing child was killed from outside, most likely by the out-of-memory
	// killer, before it could see the budget used up itself.
	killed bool
	// memoryLimit is the Go memory limit, 0 when there is none; responseCap is the size cap.
	memoryLimit int64
	responseCap int64
}

func (e *processingMemoryError) Error() string {
	return fmt.Sprintf("%v: more than %d MiB of memory to process (the response is too large or has too many small values, or the expression makes too much of it, for the memory of the controller). Simplify the expression, use a smaller source, or ask the cluster admin: the controller log says what to change",
		errProcessingMemory, e.budget>>20)
}

// adminHint says what the admin of the controller can change to let this source through. It goes
// into the log, with memoryLimit and responseCap.
func (e *processingMemoryError) adminHint() string {
	if e.killed {
		return "the processing child was killed, most likely by the out-of-memory killer before it saw its budget used up: give the controller more memory, or lower --cidr-source-processing-memory-bytes"
	}
	if e.configured {
		return "it needs more than --cidr-source-processing-memory-bytes: raise it together with the memory limit of the controller, or use a smaller source"
	}
	if e.limitedByMemory {
		return "the memory limit leaves too little for it: give the controller more memory (the chart sets GOMEMLIMIT from the container's limit), or use a smaller source"
	}
	return fmt.Sprintf("it needs more than %dx the size of the response: use a smaller source, or raise --cidr-source-max-response-bytes together with the memory limit of the controller", processingMemoryFactor)
}

// memoryLimitText is the Go memory limit as shown in the log.
func (e *processingMemoryError) memoryLimitText() string {
	if e.memoryLimit <= 0 {
		return "none (GOMEMLIMIT is not set)"
	}
	return fmt.Sprintf("%d MiB", e.memoryLimit>>20)
}

func (e *processingMemoryError) Unwrap() error { return errProcessingMemory }

// readHeapMetric reads one uint64 metric of the runtime, 0 if this runtime doesn't have it.
func readHeapMetric(name string) uint64 {
	sample := []metrics.Sample{{Name: name}}
	metrics.Read(sample)
	if sample[0].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	return sample[0].Value.Uint64()
}

// heapObjectsBytes is the memory of the heap objects now: the live ones and the dead ones the GC
// has not freed yet. It is current, unlike liveHeapBytes.
func heapObjectsBytes() uint64 { return readHeapMetric("/memory/classes/heap/objects:bytes") }

// liveHeapBytes is the memory of the objects the last GC found live; 0 before the first GC.
func liveHeapBytes() uint64 { return readHeapMetric("/gc/heap/live:bytes") }

// currentMemoryLimit is the Go memory limit, 0 when there is none (GOMEMLIMIT is not set).
func currentMemoryLimit() int64 {
	if limit := debug.SetMemoryLimit(-1); limit > 0 && limit < math.MaxInt64 { // -1 only reads it
		return limit
	}
	return 0
}

// processingMemoryBudget is how much the live heap may grow while a response of at most
// maxResponseBytes is processed, and whether it is the memory limit that sets it (and not the
// factor of the size cap).
func processingMemoryBudget(maxResponseBytes int64) (budget uint64, limitedByMemory bool) {
	budget = uint64(max(maxResponseBytes, 0)) * processingMemoryFactor
	if limit := currentMemoryLimit(); limit > 0 {
		inUse := liveHeapBytes()
		if inUse == 0 {
			inUse = heapObjectsBytes()
		}
		free := uint64(0)
		if uint64(limit) > inUse {
			free = uint64(limit) - inUse
		}
		if free/2 < budget {
			budget, limitedByMemory = free/2, true
		}
	}
	return max(budget, minProcessingMemoryBudget), limitedByMemory
}

// warnIfNoMemoryLimit warns at startup that the processing budget has only the factor of the size
// cap to go by. Called from LogEffective.
func warnIfNoMemoryLimit() {
	if currentMemoryLimit() == 0 {
		setupLog.Warnf("GOMEMLIMIT is not set: the memory budget of processing a remote CIDR source is %dx --cidr-source-max-response-bytes, so a pod with less memory than that can still be killed when a source needs more. Set GOMEMLIMIT to the container's memory limit (the chart does), and the budget adapts to it.", processingMemoryFactor)
	}
}
