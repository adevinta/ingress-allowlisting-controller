package controllers

// The processing of a remote source's response: the body in one of the supported formats (CSV,
// YAML/JSON with an optional JSONPath or CEL expression) turned into the list of strings that
// becomes status.cidrs once normalized (see normalizeExternalCIDRs).

import (
	"bufio"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"cel.dev/cel-go/cel"
	celcost "cel.dev/cel-go/common/cost"
	celenv "cel.dev/cel-go/common/env"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/overloads"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
	"cel.dev/cel-go/interpreter"
	"gopkg.in/yaml.v3"
	"k8s.io/client-go/util/jsonpath"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

const (
	// maxDocumentDepth is how deeply a decoded response may nest maps and lists (a scalar is level
	// 0). Real feeds are shallow (AWS ip-ranges.json is 3 levels deep, GitHub's /meta 4), but the
	// YAML decoder accepts 10,000, and the work of a JSONPath expression and of CEL grows with the
	// depth of the document. A response nested deeper than this is refused before any expression
	// runs on it.
	maxDocumentDepth = 32

	// maxJSONPathRecursiveDescents is the most --cidr-source-jsonpath-recursive-descents may allow.
	// Each further one visits every descendant of every value the one before returned, so the work
	// grows with the depth of the document (at most maxDocumentDepth) to that power.
	maxJSONPathRecursiveDescents = 3

	// maxJSONPathUnionFanout is by how much the unions of a JSONPath expression ([a,b], [0,1,2]) may
	// multiply the results: the product of their term counts. A union selects each of its terms, so
	// repeating one ([0,0,0]) returns the same value several times, and chained unions multiply.
	maxJSONPathUnionFanout = 8

	// maxJSONPathBlocks is how many blocks a JSONPath expression may have: its {...}, range and end
	// included, and the text between them. client-go's evaluator runs every block on the whole
	// response and keeps the results of all of them, so a block repeated a thousand times
	// ({.prefixes[*].ip_prefix}{.prefixes[*].ip_prefix}...) returns a thousand times what one does.
	maxJSONPathBlocks = 8

	// maxMappingKeys is how many keys one mapping (a JSON object) of a response may have. yaml.v3
	// compares every key of a mapping with every later one: the time grows with the square of the
	// keys (40,000 took 2.5 seconds), and for equal keys it keeps an error string per pair (2,500
	// equal keys in 14 KB took 500 MB). Real feeds have a few dozen keys per mapping at most; a
	// list of 10,000 prefixes is a list, not a mapping, and is not limited by this.
	maxMappingKeys = 1000

	// maxCELEvalDuration is how long one CEL evaluation may run. The cost limit is what stops an
	// expensive expression; this is behind it, for the work the cost does not show. A list made by
	// concatenation (a + b) is a view on its two operands, and cel-go computes its size, and so
	// every index into it, by walking all the lists it is made of, for a cost of 1. listConcatCost
	// bounds how many those are, but a loop that reads such a list again and again still runs far
	// longer than what it costs. It is the default fetch timeout: an expression holds the reconcile
	// worker no longer than a slow source can.
	maxCELEvalDuration = 30 * time.Second

	// celInterruptCheckFrequency is how many iterations of a comprehension (map, filter, all, ...)
	// run between two looks at that deadline. Only a comprehension can run long.
	celInterruptCheckFrequency = 10
)

// listConcatCost charges the concatenation of two lists (a + b) the size of the smaller one, where
// cel-go charges 1 whatever their sizes: it returns a view on both and copies nothing. So
// [data].map(a, a + a).map(a, a + a)...[0] doubles a list at each step, and 40 steps cost a few
// hundred for a list of 2^40 entries. Building it already never ends (each + asks both operands
// for their size, which walks every list they are made of), and reading the result into
// status.cidrs takes all the memory there is.
//
// Charged like this, a concatenation pays for everything it adds to its larger operand, so no list
// holds more entries than the evaluation has cost so far plus the longest list it started from (one
// of the response, or one a macro built and paid for entry by entry). The cost limit then bounds
// the result and the lists a + has to walk. The append of one entry that map and filter do for each
// entry of their result costs 1, as before.
type listConcatCost struct{}

// CallCost implements interpreter.ActualCostEstimator. It returns nil for every call that is not a
// list concatenation, which leaves the call to stringCopyCost (see celCallCost) and then to cel-go's
// own estimate. The call is recognised by the function and the values, not by its overload: data
// is dynamically typed, so the type checker often can't tell that a + is one of lists.
func (listConcatCost) CallCost(function, _ string, args []ref.Val, result ref.Val) *uint64 {
	if function != operators.Add || len(args) != 2 {
		return nil
	}
	if _, isList := result.(traits.Lister); !isList {
		return nil
	}
	left, ok := celListSize(args[0])
	if !ok {
		return nil
	}
	right, ok := celListSize(args[1])
	if !ok {
		return nil
	}
	cost := max(min(left, right), 1)
	return &cost
}

// celListSize returns the number of entries of a CEL list, and false for any other value.
func celListSize(val ref.Val) (uint64, bool) {
	lister, isList := val.(traits.Lister)
	if !isList {
		return 0, false
	}
	size, ok := lister.Size().(types.Int)
	if !ok || size < 0 {
		return 0, false
	}
	return uint64(size), true
}

// celCallCost is the cost estimator of a CEL evaluation: it charges by their values the calls
// that cel-go charges 1 whatever the sizes, see listConcatCost, stringCopyCost and comparisonCost.
type celCallCost struct{}

// CallCost implements interpreter.ActualCostEstimator. It returns nil for every other call, which
// leaves the call to cel-go's own estimate.
func (celCallCost) CallCost(function, overloadID string, args []ref.Val, result ref.Val) *uint64 {
	if callCost := (listConcatCost{}).CallCost(function, overloadID, args, result); callCost != nil {
		return callCost
	}
	if callCost := stringCopyCost(function, args); callCost != nil {
		return callCost
	}
	return comparisonCost(function, args)
}

// stringCopyCost charges the calls that copy strings and bytes into a new value: a concatenation
// (a + b) and the conversion of one into the other (bytes(s), string(b)). It returns nil for every
// other call.
//
// cel-go charges these a tenth of the length they copy, but only when the type checker could tell
// which overload the call is. data is dynamically typed, and so is all that is read from it and
// what dyn() returns: there the checker can't tell, and the call costs 1 whatever the lengths. So
// [data.s].map(a, a + a).map(a, a + a)...[0] doubles a string at each step, and 30 steps cost a
// few hundred for a string 2^30 times as long, which is more memory than the pod has. The same
// goes for data.list.map(e, bytes(data.s)), which keeps one copy of s for each entry of the list.
//
// So the call is recognised by the function and the values, as for the lists, and charged with
// cel-go's factor. The length is the one in bytes (cel-go counts the characters of a string, and
// allocates four bytes for each to do so): each unit of cost pays for 10 bytes, and the cost limit
// bounds what an evaluation copies this way. A result longer than maxCELStringBytes costs more than
// any limit, so the evaluation stops there.
func stringCopyCost(function string, args []ref.Val) *uint64 {
	var copied uint64
	switch {
	case function == operators.Add && len(args) == 2:
		left, ok := celStringOrBytesLen(args[0])
		if !ok {
			return nil
		}
		right, ok := celStringOrBytesLen(args[1])
		if !ok {
			return nil
		}
		copied = left + right
	case function == overloads.TypeConvertBytes && len(args) == 1:
		s, isString := args[0].(types.String)
		if !isString {
			return nil
		}
		copied = uint64(len(s))
	case function == overloads.TypeConvertString && len(args) == 1:
		b, isBytes := args[0].(types.Bytes)
		if !isBytes {
			return nil
		}
		copied = uint64(len(b))
	default:
		return nil
	}
	if copied > maxCELStringBytes {
		callCost := uint64(tooLongCost)
		return &callCost
	}
	callCost := max(celcost.SafeMultiplyByFactor(copied, celcost.StringTraversalCostFactor), 1)
	return &callCost
}

// celStringOrBytesLen returns the length in bytes of a CEL string or bytes value, and false for
// any other value.
func celStringOrBytesLen(val ref.Val) (uint64, bool) {
	switch v := val.(type) {
	case types.String:
		return uint64(len(v)), true
	case types.Bytes:
		return uint64(len(v)), true
	}
	return 0, false
}

// celBaseEnv is the CEL environment of every expression: the standard library without matches().
// Go's regexp runs in input length times program size, and a pattern of a few kilobytes compiles
// to millions of instructions: one call on a long string ran 40 seconds (and hours at a larger
// size). cel-go charges a call's cost only after it returns, and the deadline is looked at only
// between iterations of a comprehension, so neither stops a single call. No source needs regular
// expressions: startsWith, endsWith and contains are linear. Built once, as cel.NewEnv does with
// the standard environment; each evaluation extends it with its variable.
var celBaseEnv = sync.OnceValues(func() (*cel.Env, error) {
	withoutMatches := celenv.NewLibrarySubset().AddExcludedFunctions(celenv.NewFunction(overloads.Matches))
	return cel.NewCustomEnv(cel.StdLib(cel.StdLibSubset(withoutMatches)))
})

// errYAMLAlias refuses a response with a YAML alias (*name). Each alias builds its anchored value
// again, a !!binary one even base64-decoded into a new string each time, so a response of 1.5 MB
// with one big value aliased 4,000 times needs gigabytes, after the processing-memory guard's last
// look. yaml.v3's own check counts aliases, not their size. JSON can't have aliases, and no feed
// needs them.
var errYAMLAlias = errors.New("the response uses YAML aliases (*name), which are not accepted")

// yamlHasAlias reports whether the tree of a decoded document has an alias. It walks with an
// explicit stack, as the tree can be 10,000 levels deep, and doesn't follow aliases: it stops at
// the first one.
func yamlHasAlias(root *yaml.Node) bool {
	stack := []*yaml.Node{root}
	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if node.Kind == yaml.AliasNode {
			return true
		}
		stack = append(stack, node.Content...)
	}
	return false
}

// errYAMLDuplicateKey refuses a response with a mapping key defined twice. yaml.v3 would refuse it
// too, but only after building an error for every equal pair, which for many equal keys needs
// gigabytes, and its error quotes the key, which is the response (see yamlDecodeError).
var errYAMLDuplicateKey = errors.New("the response has a mapping key defined twice, which is not accepted")

// checkYAMLMappings refuses a mapping with more than maxMappingKeys keys, or with a key defined
// twice, before yaml.v3 compares its keys pair by pair. Keys are equal as yaml.v3 sees them: the
// same kind of node and the same text. It walks with an explicit stack, as the tree can be 10,000
// levels deep, and takes time in proportion to the size of the tree.
func checkYAMLMappings(root *yaml.Node) error {
	type key struct {
		kind  yaml.Kind
		value string
	}
	stack := []*yaml.Node{root}
	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		stack = append(stack, node.Content...)
		if node.Kind != yaml.MappingNode {
			continue
		}
		if keys := len(node.Content) / 2; keys > maxMappingKeys {
			return fmt.Errorf("the response has a mapping with %d keys, at most %d are accepted", keys, maxMappingKeys)
		}
		seen := make(map[key]struct{}, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			k := key{node.Content[i].Kind, node.Content[i].Value}
			if _, found := seen[k]; found {
				return errYAMLDuplicateKey
			}
			seen[k] = struct{}{}
		}
	}
	return nil
}

// documentNestedDeeperThan reports whether a decoded document nests maps and lists more than
// limit levels deep. It walks with an explicit stack and stops at the first value over the limit,
// so no document can overflow the stack or make it run long.
func documentNestedDeeperThan(root interface{}, limit int) bool {
	type item struct {
		value interface{}
		depth int
	}
	stack := []item{{root, 0}}
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		var children []interface{}
		switch v := it.value.(type) {
		case map[string]interface{}:
			for _, child := range v {
				children = append(children, child)
			}
		case map[interface{}]interface{}:
			for _, child := range v {
				children = append(children, child)
			}
		case []interface{}:
			children = v
		default:
			continue
		}
		if it.depth+1 > limit {
			return true
		}
		for _, child := range children {
			stack = append(stack, item{child, it.depth + 1})
		}
	}
	return false
}

// checkJSONPathCost refuses a JSONPath expression whose work can multiply. JSONPath gets neither a
// cost limit nor the fetch timeout (those only cancel network reads), and client-go's evaluator
// builds every result in memory, so the expression is checked before it runs:
//
//   - recursive descent (..) at most allowedDescents times, 0 by default
//     (--cidr-source-jsonpath-recursive-descents): client-go's walks every byte of every string as if
//     it were a list, with two reflect.Values each, so a 4 MiB string takes 610 MB, whatever the
//     document's size and depth, and each further one multiplies that by the depth. A path naming
//     the levels ({.prefixes[*].ip_prefix}) or CEL does the same work;
//   - the unions at most maxJSONPathUnionFanout together, see there;
//   - at most maxJSONPathBlocks blocks, see there.
//
// A document nested deeper than maxDocumentDepth is refused before this, and its size is capped by
// the response size limit, so what is left is about the size of the document, for each of the few
// blocks.
func checkJSONPathCost(expression string, allowedDescents int) error {
	parser, err := jsonpath.Parse("cidrs", expression)
	if err != nil {
		return fmt.Errorf("failed to parse jsonpath: %w", err)
	}
	if blocks := len(parser.Root.Nodes); blocks > maxJSONPathBlocks {
		return fmt.Errorf("jsonpath: the expression has %d blocks ({...}, and the text between them), at most %d are accepted: each one is run on the whole response and adds its results to the others", blocks, maxJSONPathBlocks)
	}
	recursions, fanout := 0, 1
	var walk func(node jsonpath.Node)
	walk = func(node jsonpath.Node) {
		switch n := node.(type) {
		case *jsonpath.ListNode:
			if n == nil {
				return
			}
			for _, child := range n.Nodes {
				walk(child)
			}
		case *jsonpath.FilterNode:
			walk(n.Left)
			walk(n.Right)
		case *jsonpath.UnionNode:
			if fanout <= maxJSONPathUnionFanout { // once over, stop multiplying: no overflow
				fanout *= max(len(n.Nodes), 1)
			}
			for _, term := range n.Nodes {
				walk(term)
			}
		case *jsonpath.RecursiveNode:
			recursions++
		}
	}
	walk(parser.Root)

	if recursions > allowedDescents {
		if allowedDescents == 0 {
			return fmt.Errorf("jsonpath: recursive descent (..) is not supported, as it walks every byte of every string of the response: name the path, e.g. {.prefixes[*].ip_prefix}, or use cel")
		}
		return fmt.Errorf("jsonpath: the expression uses recursive descent (..) %d times, at most %d is accepted: each one multiplies the work by the depth of the response", recursions, allowedDescents)
	}
	if fanout > maxJSONPathUnionFanout {
		return fmt.Errorf("jsonpath: the unions of the expression multiply the results by %d or more, at most %d is accepted", fanout, maxJSONPathUnionFanout)
	}
	return nil
}

// celEvalError is a CEL expression that failed while running on a response. Its cause can quote
// the response: cel-go names the map key it could not find and the value it could not convert. The
// error text goes into the UpToDate condition, which anyone who can read the object can read, so
// Error() says only that it failed and never the cause. The cause is for the controller's log
// (see logResponseFailure), and is still reachable with errors.As and errors.Is.
//
// Errors from compiling the expression are not wrapped: they are computed before any response
// exists, so they can't hold any of it, and the author needs them to fix the expression.
type celEvalError struct {
	cause error
}

func (e *celEvalError) Error() string {
	if e.costLimitExceeded() {
		return "failed to evaluate CEL expression: cost limit exceeded"
	}
	return "failed to evaluate CEL expression: it failed on the response (the details are in the controller log)"
}

func (e *celEvalError) Unwrap() error { return e.cause }

// costLimitExceeded says the evaluation was stopped by --cidr-source-cel-cost-limit. Nothing of the
// response is in that, and the author needs to know that this is what happened.
func (e *celEvalError) costLimitExceeded() bool {
	var cancelled interpreter.EvalCancelledError
	return errors.As(e.cause, &cancelled) && cancelled.Cause == interpreter.CostLimitExceeded
}

// yamlDecodeError is a response that the YAML decoder refused. Like celEvalError, its cause can
// quote the response: yaml.v3 names the mapping key that is defined twice, the anchor it does not
// know and the value that does not fit its tag. So Error() says only that the decoding failed, and
// the cause is for the controller's log (see logResponseFailure); it is still reachable with
// errors.As and errors.Is.
type yamlDecodeError struct {
	cause error
}

func (e *yamlDecodeError) Error() string {
	if e.empty() {
		return "failed to decode yaml: EOF"
	}
	return "failed to decode yaml: the response could not be decoded (the details are in the controller log)"
}

func (e *yamlDecodeError) Unwrap() error { return e.cause }

// empty says the response had no document at all. Nothing of the response is in that, and the
// author needs to know that this is what happened. The decoder turns a failed read into text, so
// io.EOF itself is only ever the missing document.
func (e *yamlDecodeError) empty() bool { return e.cause == io.EOF }

// jsonPathEvalError is a JSONPath expression that failed while running on a response. Like
// celEvalError, its cause can quote the response: client-go prints the value a filter got when it
// is not a list, a whole map included. So Error() says only that it failed, and the cause is for
// the controller's log (see logResponseFailure). Errors from parsing the expression are not
// wrapped: they hold only the expression, which the author needs to fix it.
type jsonPathEvalError struct {
	cause error
}

func (e *jsonPathEvalError) Error() string {
	return "failed to find results: the JSONPath expression failed on the response (the details are in the controller log)"
}

func (e *jsonPathEvalError) Unwrap() error { return e.cause }

func applyProcessor(reader io.Reader, processing ipamv1alpha1.Processing) ([]string, error) {
	return applyProcessorWithCostLimit(reader, processing, defaultCELCostLimit)
}

// applyProcessorWithCostLimit is applyProcessor with an explicit cap on the cost of a CEL evaluation.
func applyProcessorWithCostLimit(reader io.Reader, processing ipamv1alpha1.Processing, celCostLimit uint64) ([]string, error) {
	return applyProcessorWithCELLimits(reader, processing, celCostLimit, maxCELEvalDuration)
}

// processorLimits are what processing a response may cost.
type processorLimits struct {
	celCostLimit uint64        // see CIDRSourceOptions.CELCostLimit
	celTimeout   time.Duration // see maxCELEvalDuration
	// jsonPathDescents is how many recursive descents (..) a JSONPath expression may use, see
	// CIDRSourceOptions.JSONPathRecursiveDescents.
	jsonPathDescents int
}

// processorLimitsFrom are the limits opts sets for processing a response.
func processorLimitsFrom(opts CIDRSourceOptions) processorLimits {
	return processorLimits{celCostLimit: opts.CELCostLimit, celTimeout: maxCELEvalDuration, jsonPathDescents: opts.JSONPathRecursiveDescents}
}

// applyProcessorWithCELLimits is applyProcessorWithCostLimit with an explicit cap on the duration
// of a CEL evaluation too (see maxCELEvalDuration).
func applyProcessorWithCELLimits(reader io.Reader, processing ipamv1alpha1.Processing, celCostLimit uint64, celTimeout time.Duration) ([]string, error) {
	return applyProcessorWithLimits(reader, processing, processorLimits{celCostLimit: celCostLimit, celTimeout: celTimeout})
}

// applyProcessorWithLimits converts the response to CIDRs, within limits.
func applyProcessorWithLimits(reader io.Reader, processing ipamv1alpha1.Processing, limits processorLimits) ([]string, error) {
	// Default to YAML format if not specified (backward compatibility)
	format := processing.Format
	if format == "" {
		format = ipamv1alpha1.YAML
	}

	switch format {
	// Handle simple text formats CSV/LVS
	case ipamv1alpha1.CSV:
		return processCSV(reader, processing)
	// Handle YAML format (existing logic)
	case ipamv1alpha1.YAML:
		return processYAMLFormat(reader, processing, limits)
	default:
		return nil, fmt.Errorf("unsupported format: %s", format)
	}
}

func processCSV(reader io.Reader, processing ipamv1alpha1.Processing) ([]string, error) {
	// remove Byte Order Mark
	br := bufio.NewReader(reader)
	if b, err := br.Peek(3); err == nil && b[0] == 0xef && b[1] == 0xbb && b[2] == 0xbf {
		_, _ = br.Discard(3)
	}
	data := csv.NewReader(br)
	data.Comment = '#'        // Ignore comments
	data.FieldsPerRecord = -1 // Disable strict field count checking
	data.LazyQuotes = true    // Allow unescaped quotes inside fields
	data.TrimLeadingSpace = true
	csvArray, err := data.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("failed to read comma-separated values: %w", err)
	}

	// Every value goes on as it is: like the YAML path, normalizeExternalCIDRs turns bare IPs into
	// host routes and counts what is neither a CIDR nor an IP.
	cidrValues := []string{}
	for _, records := range csvArray {
		for _, record := range records {
			if v := strings.TrimSpace(record); v != "" {
				cidrValues = append(cidrValues, v)
			}
		}
	}

	return cidrValues, nil
}

// processYAMLFormat handles YAML processing with optional CEL expression or JSONPath, within limits.
func processYAMLFormat(reader io.Reader, processing ipamv1alpha1.Processing, limits processorLimits) ([]string, error) {
	celCostLimit, celTimeout := limits.celCostLimit, limits.celTimeout
	// The decoder reads the whole document into this tree first. Values are built from it only
	// below, after the last read, where the processing-memory guard no longer looks.
	var root yaml.Node
	if err := yaml.NewDecoder(reader).Decode(&root); err != nil {
		return nil, &yamlDecodeError{cause: err}
	}
	if yamlHasAlias(&root) {
		return nil, errYAMLAlias
	}
	if err := checkYAMLMappings(&root); err != nil {
		return nil, err
	}
	var data interface{}
	if err := root.Decode(&data); err != nil {
		return nil, &yamlDecodeError{cause: err}
	}
	// The decoder accepts 10,000 levels; no feed needs more than a few (see maxDocumentDepth).
	if documentNestedDeeperThan(data, maxDocumentDepth) {
		return nil, fmt.Errorf("the response is nested more than %d levels deep, which is not accepted", maxDocumentDepth)
	}

	// Prefer CEL if both are specified
	if processing.CEL != "" {
		if length, tooLong := longestStringOver(data, maxCELStringBytes); tooLong {
			return nil, &errCELStringTooLong{where: "the response", length: length}
		}
		// Convert Go data to CEL value
		celData := convertToCELValue(data)

		// Determine the type based on the data structure
		var varType *cel.Type
		if _, isList := celData.([]interface{}); isList {
			varType = cel.ListType(cel.AnyType)
		} else {
			varType = cel.AnyType
		}

		// Create CEL environment: the standard one without matches (see celBaseEnv)
		base, err := celBaseEnv()
		if err != nil {
			return nil, fmt.Errorf("failed to create CEL environment: %w", err)
		}
		env, err := base.Extend(
			cel.Variable("data", varType),
		)
		if err != nil {
			return nil, fmt.Errorf("failed to create CEL environment: %w", err)
		}

		// Parse and type-check the expression
		ast, issues := env.Compile(processing.CEL)
		if issues != nil && issues.Err() != nil {
			if strings.Contains(issues.Err().Error(), "undeclared reference to 'matches'") {
				return nil, fmt.Errorf("failed to compile CEL expression: %w (matches() is not available, as one call can run for hours: use startsWith, endsWith or contains)", issues.Err())
			}
			return nil, fmt.Errorf("failed to compile CEL expression: %w", issues.Err())
		}
		if err := checkCELLiterals(ast); err != nil {
			return nil, fmt.Errorf("failed to compile CEL expression: %w", err)
		}

		// Create the program. The cost limit counts the concatenations and the copies of strings
		// by their size (see celCallCost), and the comprehensions look at the deadline of the
		// evaluation.
		prg, err := env.Program(ast,
			cel.CostLimit(celCostLimit),
			cel.CostTracking(celCallCost{}),
			cel.InterruptCheckFrequency(celInterruptCheckFrequency),
		)
		if err != nil {
			return nil, fmt.Errorf("failed to create CEL program: %w", err)
		}

		// Evaluate the expression, for no longer than celTimeout
		ctx, cancel := context.WithTimeout(context.Background(), celTimeout)
		defer cancel()
		out, _, err := prg.ContextEval(ctx, map[string]interface{}{
			"data": celData,
		})
		if err != nil {
			evalErr := &celEvalError{cause: err}
			if ctx.Err() != nil && !evalErr.costLimitExceeded() {
				// Nothing of the response is in this, and the author needs to know what happened.
				return nil, fmt.Errorf("failed to evaluate CEL expression: it did not finish in %s", celTimeout)
			}
			return nil, evalErr
		}

		// Convert CEL result to list of strings
		return extractCIDRsFromCELValue(out)
	}

	// Fall back to JSONPath for backward compatibility
	if processing.JSONPath != "" {
		parser := jsonpath.New("cidrs")
		err := parser.Parse(processing.JSONPath)
		if err != nil {
			return nil, fmt.Errorf("failed to parse jsonpath: %w", err)
		}
		if err := checkJSONPathCost(processing.JSONPath, limits.jsonPathDescents); err != nil {
			return nil, err
		}

		parser.AllowMissingKeys(true)
		results, err := parser.FindResults(data)
		if err != nil {
			return nil, &jsonPathEvalError{cause: err}
		}

		cidrValues := []string{}
		for _, result := range results {
			for _, value := range result {
				if !value.CanInterface() {
					return nil, fmt.Errorf("unexpected value type %T", value.Kind())
				}
				switch v := value.Interface().(type) {
				case []any:
					for _, item := range v {
						cidr, ok := item.(string)
						if !ok {
							return nil, fmt.Errorf("unexpected value type %T", item)
						}
						cidrValues = append(cidrValues, cidr)
					}
				case []string:
					cidrValues = append(cidrValues, v...)
				case string:
					cidrValues = append(cidrValues, v)
				default:
					return nil, fmt.Errorf("unexpected value type %T", v)
				}
			}
		}
		return cidrValues, nil
	}

	// Default YAML decoding (expecting a list of strings)
	// Decode directly from the data we already have
	if strSlice, ok := data.([]string); ok {
		return strSlice, nil
	}
	if strSlice, ok := data.([]interface{}); ok {
		result := []string{}
		for _, item := range strSlice {
			if str, ok := item.(string); ok {
				result = append(result, str)
			}
		}
		return result, nil
	}
	return nil, fmt.Errorf("failed to decode yaml CIDRs: expected list of strings")
}

// convertToCELValue converts Go interface{} to CEL-compatible value
func convertToCELValue(v interface{}) interface{} {
	switch val := v.(type) {
	case map[interface{}]interface{}:
		// YAML maps are map[interface{}]interface{}, convert to map[string]interface{}
		result := make(map[string]interface{})
		for k, v := range val {
			key, ok := k.(string)
			if !ok {
				key = fmt.Sprintf("%v", k)
			}
			result[key] = convertToCELValue(v)
		}
		return result
	case []interface{}:
		result := make([]interface{}, len(val))
		for i, item := range val {
			result[i] = convertToCELValue(item)
		}
		return result
	default:
		return v
	}
}

// extractCIDRsFromCELValue extracts CIDR strings from a CEL value
func extractCIDRsFromCELValue(val ref.Val) ([]string, error) {
	cidrValues := []string{}

	// Check if it's a string
	if strVal, ok := val.(types.String); ok {
		return []string{string(strVal)}, nil
	}

	// Check if it's a list/lister
	if lister, ok := val.(traits.Lister); ok {
		iter := lister.Iterator()
		for iter.HasNext() == types.True {
			item := iter.Next()
			// Check if item is a string
			if strVal, ok := item.(types.String); ok {
				cidrValues = append(cidrValues, string(strVal))
			} else {
				// Try to get underlying Go value
				goItemVal := item.Value()
				if str, ok := goItemVal.(string); ok {
					cidrValues = append(cidrValues, str)
				} else {
					// Non-string value - this is an error
					return nil, fmt.Errorf("unexpected value type %T", goItemVal)
				}
			}
		}
		return cidrValues, nil
	}

	// Try to get the underlying Go value
	goVal := val.Value()
	if goVal == nil {
		return nil, fmt.Errorf("CEL value is nil")
	}

	// Handle Go native types
	switch v := goVal.(type) {
	case string:
		return []string{v}, nil
	case []string:
		return v, nil
	case []interface{}:
		for _, item := range v {
			if str, ok := item.(string); ok {
				cidrValues = append(cidrValues, str)
			} else {
				// Non-string value - this is an error
				return nil, fmt.Errorf("unexpected value type %T", item)
			}
		}
		return cidrValues, nil
	default:
		// Try to convert to string
		if strVal, ok := val.ConvertToType(types.StringType).(types.String); ok {
			return []string{string(strVal)}, nil
		}
		return nil, fmt.Errorf("unexpected CEL value type %T (Go value: %T)", val, goVal)
	}
}
