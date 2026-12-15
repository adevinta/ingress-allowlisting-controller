package controllers

// The processing of a remote source's response: the body in one of the supported formats (CSV,
// YAML/JSON with an optional JSONPath or CEL expression) turned into the list of strings that
// becomes status.cidrs once normalized (see normalizeExternalCIDRs).

import (
	"bufio"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
	"cel.dev/cel-go/interpreter"
	"gopkg.in/yaml.v3"
	"k8s.io/client-go/util/jsonpath"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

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

// applyProcessorWithCostLimit converts the response to CIDRs, with a cap on the cost of a CEL
// evaluation. Its time and memory are bounded by the processing child that runs it (see
// cidr_processing_child.go); the cost limit stops most expensive expressions long before, in
// milliseconds.
func applyProcessorWithCostLimit(reader io.Reader, processing ipamv1alpha1.Processing, celCostLimit uint64) ([]string, error) {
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
		return processYAMLFormat(reader, processing, celCostLimit)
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

// processYAMLFormat handles YAML processing with optional CEL expression or JSONPath.
func processYAMLFormat(reader io.Reader, processing ipamv1alpha1.Processing, celCostLimit uint64) ([]string, error) {
	var data interface{}
	if err := yaml.NewDecoder(reader).Decode(&data); err != nil {
		return nil, &yamlDecodeError{cause: err}
	}

	// Prefer CEL if both are specified
	if processing.CEL != "" {
		// Convert Go data to CEL value
		celData := convertToCELValue(data)

		// Determine the type based on the data structure
		var varType *cel.Type
		if _, isList := celData.([]interface{}); isList {
			varType = cel.ListType(cel.AnyType)
		} else {
			varType = cel.AnyType
		}

		env, err := cel.NewEnv(
			cel.Variable("data", varType),
		)
		if err != nil {
			return nil, fmt.Errorf("failed to create CEL environment: %w", err)
		}

		// Parse and type-check the expression
		ast, issues := env.Compile(processing.CEL)
		if issues != nil && issues.Err() != nil {
			return nil, fmt.Errorf("failed to compile CEL expression: %w", issues.Err())
		}

		// The cost limit stops most expensive expressions in milliseconds. What it doesn't see
		// (one call that runs long, or builds a large value) the processing child's time and
		// memory limits stop.
		prg, err := env.Program(ast, cel.CostLimit(celCostLimit))
		if err != nil {
			return nil, fmt.Errorf("failed to create CEL program: %w", err)
		}

		out, _, err := prg.Eval(map[string]interface{}{
			"data": celData,
		})
		if err != nil {
			return nil, &celEvalError{cause: err}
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
