package controllers

import (
	"fmt"
	"math"

	"cel.dev/cel-go/cel"
	celast "cel.dev/cel-go/common/ast"
	celcost "cel.dev/cel-go/common/cost"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
)

// maxCELStringBytes is the longest string (or bytes value) a CEL expression may work with: in the
// response, as a literal of the expression, or built by it (a + b, bytes(s), string(b)). Comparing
// strings (in, ==, <) reads them byte by byte, and cel-go charges a comparison per entry, or 1,
// whatever the lengths, and only looks at the deadline between iterations of a comprehension. So
// one data.big2 in data.list.map(x, data.big), with two strings of 2.4 MB, read gigabytes in one
// call that nothing could interrupt, and 50 of them ran for 25 seconds. With this cap, one
// comparison reads at most 4 KiB, so one call over the longest list the cost limit lets an
// expression build reads about 2 GB at most, and the deadline is looked at often enough again.
// Real feeds have strings of a few dozen bytes: CIDRs, regions, service names, host names.
const maxCELStringBytes = 4 << 10

// errCELStringTooLong is a string longer than maxCELStringBytes, in the response or in the
// expression. The text names only a length, never the string.
type errCELStringTooLong struct {
	where  string
	length int
}

func (e *errCELStringTooLong) Error() string {
	return fmt.Sprintf("%s has a string of %d bytes, at most %d are accepted with a cel expression: comparing long strings can't be interrupted", e.where, e.length, maxCELStringBytes)
}

// longestStringOver returns the length of a string of the decoded response longer than limit,
// map keys included, and false if there is none.
func longestStringOver(root interface{}, limit int) (int, bool) {
	stack := []interface{}{root}
	for len(stack) > 0 {
		value := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch v := value.(type) {
		case string:
			if len(v) > limit {
				return len(v), true
			}
		case []byte:
			if len(v) > limit {
				return len(v), true
			}
		case map[string]interface{}:
			for key, child := range v {
				if len(key) > limit {
					return len(key), true
				}
				stack = append(stack, child)
			}
		case map[interface{}]interface{}:
			for key, child := range v {
				stack = append(stack, key, child)
			}
		case []interface{}:
			stack = append(stack, v...)
		}
	}
	return 0, false
}

// checkCELLiterals refuses an expression with a string or bytes literal longer than
// maxCELStringBytes: it is compared like any other string.
func checkCELLiterals(ast *cel.Ast) error {
	var tooLong int
	celast.PreOrderVisit(ast.NativeRep().Expr(), celast.NewExprVisitor(func(e celast.Expr) {
		if tooLong > 0 || e.Kind() != celast.LiteralKind {
			return
		}
		if length, ok := celStringOrBytesLen(e.AsLiteral()); ok && length > maxCELStringBytes {
			tooLong = int(length)
		}
	}))
	if tooLong > 0 {
		return &errCELStringTooLong{where: "the expression", length: tooLong}
	}
	return nil
}

// tooLongCost is the cost of a call that builds a string longer than maxCELStringBytes: more than
// any cost limit, so the evaluation stops there. Not math.MaxUint64: cel-go adds a call's cost to
// the total with +, which would wrap around.
const tooLongCost = math.MaxUint64 / 4

// comparisonCost charges a comparison by the bytes it reads, a tenth of them as for copies (see
// stringCopyCost), where cel-go charges an entry or 1:
//
//   - s in list: s against every entry of the same length (Go compares the length first), plus one
//     for each entry, which is what cel-go charges when it knows the list is a list;
//   - a == b and a != b: two strings or bytes of the same length, or two lists entry by entry;
//   - a < b, <=, >, >=: two strings or bytes, up to the shorter one.
//
// The call has run when it is charged, so this does not stop that call: maxCELStringBytes bounds
// it. It makes such calls count, so the cost limit bounds how many run. It returns nil for every
// other call.
func comparisonCost(function string, args []ref.Val) *uint64 {
	if len(args) != 2 {
		return nil
	}
	var read, entries uint64
	switch function {
	case operators.In, operators.OldIn:
		needle, ok := celStringOrBytesLen(args[0])
		if !ok {
			return nil
		}
		list, isList := args[1].(traits.Lister)
		if !isList {
			return nil
		}
		for it := list.Iterator(); it.HasNext() == types.True; {
			entries++
			if length, ok := celStringOrBytesLen(it.Next()); ok && length == needle {
				read += length
			}
		}
	case operators.Equals, operators.NotEquals:
		if left, ok := celStringOrBytesLen(args[0]); ok {
			right, ok := celStringOrBytesLen(args[1])
			if !ok || left != right {
				return nil
			}
			read = left
			break
		}
		leftList, isList := args[0].(traits.Lister)
		rightList, isOtherList := args[1].(traits.Lister)
		if !isList || !isOtherList {
			return nil
		}
		left, right := leftList.Iterator(), rightList.Iterator()
		for left.HasNext() == types.True && right.HasNext() == types.True {
			entries++
			l, lok := celStringOrBytesLen(left.Next())
			r, rok := celStringOrBytesLen(right.Next())
			if lok && rok && l == r {
				read += l
			}
		}
	case operators.Less, operators.LessEquals, operators.Greater, operators.GreaterEquals:
		left, ok := celStringOrBytesLen(args[0])
		if !ok {
			return nil
		}
		right, ok := celStringOrBytesLen(args[1])
		if !ok {
			return nil
		}
		read = min(left, right)
	default:
		return nil
	}
	callCost := max(celcost.SafeAdd(entries, celcost.SafeMultiplyByFactor(read, celcost.StringTraversalCostFactor)), 1)
	return &callCost
}
