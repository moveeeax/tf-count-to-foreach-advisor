package advisor

import (
	"fmt"
	"sort"
	"strings"
)

// Severity orders findings so --fail-on can gate on a threshold.
type Severity int

const (
	SevLow Severity = iota + 1
	SevMedium
	SevHigh
)

func (s Severity) String() string {
	switch s {
	case SevHigh:
		return "high"
	case SevMedium:
		return "medium"
	case SevLow:
		return "low"
	}
	return "unknown"
}

// ParseSeverity accepts the names used by --fail-on.
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low":
		return SevLow, nil
	case "medium", "med":
		return SevMedium, nil
	case "high":
		return SevHigh, nil
	}
	return 0, fmt.Errorf("unknown severity %q (want low, medium or high)", s)
}

// Check identifiers. These are the values accepted by --only.
const (
	CheckListFanout     = "count-list-fanout"
	CheckIndexReference = "count-index-reference"
	CheckNestedModule   = "nested-count-module"
	CheckUnclassified   = "count-unclassified"
)

// AllChecks lists every check the advisor can report.
func AllChecks() []string {
	return []string{CheckListFanout, CheckIndexReference, CheckNestedModule, CheckUnclassified}
}

// CountKind is the classification of a count expression.
type CountKind string

const (
	// KindToggle is a bool-to-int conditional or a literal 0/1: a legitimate
	// use of count that for_each would only make worse.
	KindToggle CountKind = "toggle"
	// KindListFanout is count driven by the length of a collection, which
	// makes the resource address positional.
	KindListFanout CountKind = "list-fanout"
	// KindUnknown is an expression the advisor could not classify.
	KindUnknown CountKind = "unknown"
)

// Finding is one reported problem.
type Finding struct {
	Check      string   `json:"check"`
	Severity   string   `json:"severity"`
	File       string   `json:"file"`
	Line       int      `json:"line"`
	Address    string   `json:"address"`
	Kind       string   `json:"count_kind,omitempty"`
	CountExpr  string   `json:"count_expr,omitempty"`
	Message    string   `json:"message"`
	Suggestion string   `json:"suggestion,omitempty"`
	Rewrites   []string `json:"body_rewrites,omitempty"`

	sev Severity
}

// Severity as an ordered value, for gating.
func (f Finding) Level() Severity { return f.sev }

// Resource is a resource or module block that carries a count argument.
type Resource struct {
	// BlockType is "resource" or "module".
	BlockType string
	// Type is the resource type ("aws_subnet"); empty for modules.
	Type string
	// Name is the local name.
	Name string
	// Address is "aws_subnet.private" or "module.vpc".
	Address string
	File    string
	Line    int

	Kind      CountKind
	CountExpr string
	// FanoutSource is the traversal the count length is taken from,
	// e.g. "var.subnet_cidrs". Empty when unresolved.
	FanoutSource string
	// StaticKeys are the element values when the fan-out list could be
	// resolved to a static list of strings.
	StaticKeys []string
	// IndexedCollections are collections the body indexes with count.index.
	IndexedCollections []string
	// BodyRefs are body attributes that need an each.value rewrite.
	BodyRefs []string
	// Stateful is true when the resource type is one where a recreate hurts.
	Stateful bool
}

func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].sev != fs[j].sev {
			return fs[i].sev > fs[j].sev
		}
		if fs[i].File != fs[j].File {
			return fs[i].File < fs[j].File
		}
		if fs[i].Line != fs[j].Line {
			return fs[i].Line < fs[j].Line
		}
		return fs[i].Check < fs[j].Check
	})
}
