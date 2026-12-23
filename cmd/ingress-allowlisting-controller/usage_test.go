package main

import (
	"bytes"
	"flag"
	"io"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFlagGroupRecordsOnlyTheFlagsItRegisters(t *testing.T) {
	flag.Bool("usage-test-before", false, "registered outside any group")
	flagGroup("Test group", func() {
		flag.Bool("usage-test-inside-b", false, "")
		flag.String("usage-test-inside-a", "", "")
	})

	assert.Equal(t, "Test group", flagGroups["usage-test-inside-a"])
	assert.Equal(t, "Test group", flagGroups["usage-test-inside-b"])
	assert.NotContains(t, flagGroups, "usage-test-before")
}

// withTerminal pins the width the help output lays out at and whether it uses colors, and
// restores the real ones afterwards.
func withTerminal(t *testing.T, width int, color bool) {
	t.Helper()
	orig := usageTerminal
	usageTerminal = func(io.Writer) (int, bool) { return width, color }
	t.Cleanup(func() { usageTerminal = orig })
}

// withWidth is withTerminal without colors.
func withWidth(t *testing.T, width int) { withTerminal(t, width, false) }

func TestPrintUsage(t *testing.T) {
	var out bytes.Buffer
	fs := flag.NewFlagSet("controller", flag.ContinueOnError)
	fs.SetOutput(&out)
	fs.Bool("service-support-enabled", false, "Enable Service support")
	fs.Duration("cidr-source-fetch-timeout", 30*time.Second, "Fetch timeout")
	fs.Bool("http-headers-enabled", true, "Enable headers")
	fs.String("metrics-addr", ":8080", "Metrics address")
	fs.String("kubeconfig", "", "Not grouped, like the controller-runtime flag")
	groups := map[string]string{
		"service-support-enabled":   "Service",
		"cidr-source-fetch-timeout": "CIDRs",
		"http-headers-enabled":      "CIDRs",
	}

	withWidth(t, 100)
	printUsage(fs, groups)
	got := out.String()

	t.Run("General first, then groups alphabetically, flags alphabetically within a group", func(t *testing.T) {
		assertInOrder(t, got,
			"# General", "-kubeconfig", "-metrics-addr",
			"# CIDRs", "-cidr-source-fetch-timeout", "-http-headers-enabled",
			"# Service", "-service-support-enabled",
		)
	})

	t.Run("two columns: the description starts on the flag's line", func(t *testing.T) {
		// The longest flag line is "  --cidr-source-fetch-timeout duration", so the descriptions
		// start two spaces after it: left = 39.
		const left = len("  --cidr-source-fetch-timeout duration") + 2
		assert.Contains(t, got, "  --cidr-source-fetch-timeout duration  Fetch timeout (default 30s)\n")
		assert.Contains(t, got, "  --http-headers-enabled"+strings.Repeat(" ", left-len("  --http-headers-enabled"))+"Enable headers (default true)\n")
		assert.Contains(t, got, "  --service-support-enabled"+strings.Repeat(" ", left-len("  --service-support-enabled"))+"Enable Service support\n",
			"zero defaults are not printed; the column width is shared by all groups")
	})

	t.Run("the default is printed even after the flag was set", func(t *testing.T) {
		out.Reset()
		require.NoError(t, fs.Set("cidr-source-fetch-timeout", "1m"))
		printUsage(fs, groups)
		assert.Contains(t, out.String(), "Fetch timeout (default 30s)")
	})
}

// TestPrintUsageWrapsLongDescriptions verifies that a long description is word-wrapped into the
// description column, with every continuation line aligned to it and nothing past the width.
func TestPrintUsageWrapsLongDescriptions(t *testing.T) {
	const width = 80
	withWidth(t, width)
	var out bytes.Buffer
	fs := flag.NewFlagSet("controller", flag.ContinueOnError)
	fs.SetOutput(&out)
	fs.String("a-very-long-flag-name-for-the-column", "", strings.Repeat("word ", 30))
	printUsage(fs, nil)
	got := out.String()
	assert.True(t, utf8.ValidString(got))

	left := len("  --a-very-long-flag-name-for-the-column string") + 2
	words := 0
	for _, line := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
		if line == "" || strings.HasPrefix(line, "Usage of ") || strings.HasPrefix(line, "# ") {
			continue // the header lines, not part of the two columns
		}
		assert.LessOrEqual(t, len(line), width, "%q is past the width", line)
		assert.True(t, strings.HasPrefix(line, "  --") || strings.HasPrefix(line, strings.Repeat(" ", left)),
			"%q is neither a flag line nor aligned to the description column", line)
		for _, word := range strings.Fields(line) {
			if word == "word" {
				words++
			}
		}
	}
	assert.Equal(t, 30, words, "every word of the description is printed")
}

// TestPrintUsageStackedOnNarrowTerminal verifies the fallback: below 60 columns the help uses the
// flag package's format, the flag line and the description on its own indented line.
func TestPrintUsageStackedOnNarrowTerminal(t *testing.T) {
	withWidth(t, 40)
	var out bytes.Buffer
	fs := flag.NewFlagSet("controller", flag.ContinueOnError)
	fs.SetOutput(&out)
	fs.Duration("cidr-source-fetch-timeout", 30*time.Second, "Fetch timeout")
	printUsage(fs, nil)

	assert.Contains(t, out.String(), "  --cidr-source-fetch-timeout duration\n    \tFetch timeout (default 30s)\n")
}

// TestPrintUsageKeepsRunesWhole verifies that a description with multi-byte runes is wrapped at
// word boundaries and stays valid UTF-8.
func TestPrintUsageKeepsRunesWhole(t *testing.T) {
	withWidth(t, 80)
	var out bytes.Buffer
	fs := flag.NewFlagSet("controller", flag.ContinueOnError)
	fs.SetOutput(&out)
	fs.String("short", "", strings.Repeat("café éclair ", 10))
	printUsage(fs, nil)

	got := out.String()
	assert.True(t, utf8.ValidString(got))
	assert.Contains(t, got, "café", "no mid-rune cut")
}

func assertInOrder(t *testing.T, s string, parts ...string) {
	t.Helper()
	pos := 0
	for _, p := range parts {
		i := strings.Index(s[pos:], p)
		if !assert.GreaterOrEqual(t, i, 0, "%q missing or out of order in:\n%s", p, s) {
			return
		}
		pos += i + len(p)
	}
}

// TestPrintUsageColorsGroupNames verifies that the group names are green — the name only — when
// the output may use ANSI colors, and plain otherwise: without a terminal (as in tests) there are
// no colors.
func TestPrintUsageColorsGroupNames(t *testing.T) {
	withTerminal(t, 100, true)

	var out bytes.Buffer
	fs := flag.NewFlagSet("controller", flag.ContinueOnError)
	fs.SetOutput(&out)
	fs.Bool("service-support-enabled", false, "Enable Service support")
	printUsage(fs, map[string]string{"service-support-enabled": "Service"})

	got := out.String()
	assert.Contains(t, got, "# \x1b[32mService\x1b[0m\n", "the group name is green, the \"# \" is not")
	assert.NotContains(t, got, "\x1b[32mEnable", "flags stay plain")
}

// TestPrintUsageOneLetterFlag verifies a one-letter flag without a value, which the flag package
// prints with its description on the same line after a tab: it gets the two columns too.
func TestPrintUsageOneLetterFlag(t *testing.T) {
	withWidth(t, 80)
	var out bytes.Buffer
	fs := flag.NewFlagSet("controller", flag.ContinueOnError)
	fs.SetOutput(&out)
	fs.Bool("v", false, "Verbose")
	fs.Bool("no-desc", false, "")
	printUsage(fs, nil)

	got := out.String()
	// The column starts 2 spaces after the longest flag line, "  --no-desc".
	assert.Contains(t, got, "  --v"+strings.Repeat(" ", len("  --no-desc")+2-len("  --v"))+"Verbose\n")
	assert.Contains(t, got, "  --no-desc\n", "no trailing spaces after a flag without a description")
}
