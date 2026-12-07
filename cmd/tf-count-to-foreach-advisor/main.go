// Command tf-count-to-foreach-advisor separates safe Terraform count toggles
// from positional list fan-outs that should be for_each, and emits the moved
// blocks needed to migrate without a destroy.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/moveeeax/tf-count-to-foreach-advisor/internal/advisor"
)

// version is the released version; overridden with -ldflags at release time.
var version = "0.1.0"

const usage = `tf-count-to-foreach-advisor — find the count uses that will cost you a destroy

Usage:
  tf-count-to-foreach-advisor --from-files <dir|file>[,<dir|file>...] [flags]

Flags:
  --from-files string     Directories or .tf files to parse, comma separated. Directories
                          are walked recursively; .terraform and .git are skipped. (default ".")
  --emit-moved            Print moved blocks for the migration instead of a report.
  --json                  Shorthand for --format json.
  --format string         Output format: table or json. (default "table")
  --only string           Comma-separated checks to report. Default: all.
                          Checks: count-list-fanout, count-index-reference,
                          nested-count-module, count-unclassified
  --ignore-name string    Regular expression; resource addresses that match are skipped.
  --fail-on string        Exit 1 when a finding at this severity or above exists:
                          low, medium or high, or "none" to always exit 0. (default "medium")
  --stateful-types string Extra resource types to treat as stateful (high severity),
                          comma separated, added to the built-in list.
  --version               Print the version and exit.

Exit codes:
  0  no findings at or above --fail-on
  1  at least one finding at or above --fail-on
  2  usage or parse error

Everything is read-only and offline: no terraform init, no provider downloads, no state.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tf-count-to-foreach-advisor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }

	fromFiles := fs.String("from-files", ".", "directories or .tf files, comma separated")
	emitMoved := fs.Bool("emit-moved", false, "print moved blocks for the migration")
	asJSON := fs.Bool("json", false, "shorthand for --format json")
	format := fs.String("format", "table", "output format: table or json")
	only := fs.String("only", "", "comma-separated checks to report")
	ignoreName := fs.String("ignore-name", "", "regex of resource addresses to skip")
	failOn := fs.String("fail-on", "medium", "severity gate: low, medium, high or none")
	statefulTypes := fs.String("stateful-types", "", "extra stateful resource types")
	showVersion := fs.Bool("version", false, "print version and exit")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "tf-count-to-foreach-advisor %s\n", version)
		return 0
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected argument %q; pass paths with --from-files\n", fs.Arg(0))
		return 2
	}

	if *asJSON {
		*format = "json"
	}
	if *format != "table" && *format != "json" {
		fmt.Fprintf(stderr, "error: unknown --format %q (want table or json)\n", *format)
		return 2
	}

	gate := advisor.Severity(0)
	if strings.ToLower(strings.TrimSpace(*failOn)) != "none" {
		s, err := advisor.ParseSeverity(*failOn)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		gate = s
	}

	onlySet, err := advisor.ParseOnly(*only)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	var ignoreRe *regexp.Regexp
	if strings.TrimSpace(*ignoreName) != "" {
		ignoreRe, err = regexp.Compile(*ignoreName)
		if err != nil {
			fmt.Fprintf(stderr, "error: bad --ignore-name regex: %v\n", err)
			return 2
		}
	}

	files, err := advisor.CollectFiles(strings.Split(*fromFiles, ","))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	stateful := advisor.StatefulSet(strings.Split(*statefulTypes, ","))
	mod, err := advisor.Load(files, stateful)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	opts := advisor.Options{Only: onlySet, IgnoreName: ignoreRe}

	if *emitMoved {
		fmt.Fprint(stdout, advisor.EmitMoved(mod, opts))
		return 0
	}

	findings := advisor.Analyze(mod, opts)
	if *format == "json" {
		if err := advisor.WriteJSON(stdout, mod, findings); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
	} else {
		advisor.WriteTable(stdout, mod, findings)
	}

	if gate != 0 && advisor.MaxSeverity(findings) >= gate {
		return 1
	}
	return 0
}
