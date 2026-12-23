package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

const generalFlagGroup = "General"

// The -help output shows two columns: the flag lines left, in one column shared by all groups so
// the sections align, and the descriptions word-wrapped right. When less than usageMinDescWidth
// is left for the descriptions, it prints the flag package's own format instead: the flag line,
// then the description on its own indented line.
const (
	usageMinDescWidth = 24
	usageDefaultWidth = 100 // when the output is not a terminal (pipes, CI)
)

// usageTerminal returns the width the -help output lays out at, and whether it may use ANSI
// colors: only on a terminal whose TERM understands them. Overridden in tests.
var usageTerminal = func(out io.Writer) (width int, color bool) {
	f, ok := out.(*os.File)
	if !ok {
		return usageDefaultWidth, false
	}
	w, _, err := term.GetSize(int(f.Fd()))
	if err != nil || w < 1 {
		return usageDefaultWidth, false
	}
	t := os.Getenv("TERM")
	return w, t != "" && t != "dumb"
}

// flagGroups maps a flag name to its -help group. Flags not registered through flagGroup (e.g.
// -kubeconfig, registered by controller-runtime) are shown under General.
var flagGroups = map[string]string{}

// flagGroup registers the flags declared in register under a -help group.
func flagGroup(title string, register func()) {
	before := map[string]bool{}
	flag.VisitAll(func(f *flag.Flag) { before[f.Name] = true })
	register()
	flag.VisitAll(func(f *flag.Flag) {
		if !before[f.Name] {
			flagGroups[f.Name] = title
		}
	})
}

// printUsage prints the flags of fs by group: General first, then the other groups alphabetically,
// flags alphabetically within a group.
func printUsage(fs *flag.FlagSet, groups map[string]string) {
	out := fs.Output()
	fmt.Fprintf(out, "Usage of %s:\n", fs.Name())

	byGroup := map[string]*flag.FlagSet{}
	var titles []string
	fs.VisitAll(func(f *flag.Flag) { // VisitAll is alphabetical
		title, ok := groups[f.Name]
		if !ok {
			title = generalFlagGroup
		}
		if byGroup[title] == nil {
			byGroup[title] = flag.NewFlagSet(title, flag.ContinueOnError)
			titles = append(titles, title)
		}
		// Re-register the flag in its group's set so PrintDefaults formats it; keep the original
		// default, as Var records the current value.
		byGroup[title].Var(f.Value, f.Name, f.Usage)
		byGroup[title].Lookup(f.Name).DefValue = f.DefValue
	})

	sort.Slice(titles, func(i, j int) bool {
		if (titles[i] == generalFlagGroup) != (titles[j] == generalFlagGroup) {
			return titles[i] == generalFlagGroup
		}
		return titles[i] < titles[j]
	})

	// The flag package renders every flag: it knows the type placeholders and which defaults to
	// show. Each render is split into flag lines and descriptions, and laid out in two columns.
	renders := make([]string, len(titles))
	left := 0 // the description column, 2 spaces after the longest flag line
	for i, title := range titles {
		var buf bytes.Buffer
		byGroup[title].SetOutput(&buf)
		byGroup[title].PrintDefaults()
		// "--", as the descriptions, docs and chart write the flags; the flag package takes both.
		renders[i] = strings.ReplaceAll("\n"+buf.String(), "\n  -", "\n  --")[1:]
		for _, f := range flagHelps(renders[i]) {
			left = max(left, len(f.line)+2)
		}
	}

	width, color := usageTerminal(out)
	for i, title := range titles {
		if color {
			title = "\x1b[32m" + title + "\x1b[0m" // the group name in green, the "# " plain
		}
		fmt.Fprintf(out, "\n# %s\n", title)
		if width-left < usageMinDescWidth {
			fmt.Fprint(out, renders[i])
			continue
		}
		for _, f := range flagHelps(renders[i]) {
			name := f.line // on the first line only
			for _, line := range wrapWords(f.desc, width-left) {
				fmt.Fprintln(out, strings.TrimRight(fmt.Sprintf("%-*s%s", left, name, line), " "))
				name = ""
			}
		}
	}
}

// flagHelp is one flag of a PrintDefaults render: its flag line and its description.
type flagHelp struct{ line, desc string }

// flagHelps splits a PrintDefaults render into its flags. The description follows the flag line
// on an indented line, or on the same line after a tab for a one-letter flag without a value.
// Lines of a description with its own newlines are joined with spaces.
func flagHelps(render string) []flagHelp {
	var flags []flagHelp
	for _, line := range strings.Split(render, "\n") {
		switch {
		case strings.HasPrefix(line, "  --"):
			name, desc, _ := strings.Cut(line, "\t")
			flags = append(flags, flagHelp{name, desc})
		case len(flags) > 0 && strings.TrimSpace(line) != "":
			last := &flags[len(flags)-1]
			last.desc = strings.TrimSpace(last.desc + " " + strings.TrimSpace(line))
		}
	}
	return flags
}

// wrapWords breaks s into lines of at most width runes, cutting at spaces. A word longer than
// width is not broken: it overflows its line. An empty s gives one empty line.
func wrapWords(s string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		switch {
		case line == "":
			line = word
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) <= width:
			line += " " + word
		default:
			lines = append(lines, line)
			line = word
		}
	}
	return append(lines, line)
}
