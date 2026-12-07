package advisor

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Summary counts findings by severity so CI logs stay readable.
type Summary struct {
	Files      int `json:"files"`
	CountUses  int `json:"count_uses"`
	Toggles    int `json:"toggles"`
	ListFanout int `json:"list_fanouts"`
	High       int `json:"high"`
	Medium     int `json:"medium"`
	Low        int `json:"low"`
}

type jsonReport struct {
	Tool     string    `json:"tool"`
	Summary  Summary   `json:"summary"`
	Findings []Finding `json:"findings"`
}

// Summarize builds the counts shown in both output formats.
func Summarize(m *Module, findings []Finding) Summary {
	s := Summary{Files: len(m.Files), CountUses: len(m.Resources)}
	for _, r := range m.Resources {
		switch r.Kind {
		case KindToggle:
			s.Toggles++
		case KindListFanout:
			s.ListFanout++
		}
	}
	for _, f := range findings {
		switch f.sev {
		case SevHigh:
			s.High++
		case SevMedium:
			s.Medium++
		case SevLow:
			s.Low++
		}
	}
	return s
}

// WriteJSON renders the machine-readable report.
func WriteJSON(w io.Writer, m *Module, findings []Finding) error {
	if findings == nil {
		findings = []Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(jsonReport{
		Tool:     "tf-count-to-foreach-advisor",
		Summary:  Summarize(m, findings),
		Findings: findings,
	})
}

// WriteTable renders the human-readable report.
func WriteTable(w io.Writer, m *Module, findings []Finding) {
	s := Summarize(m, findings)
	fmt.Fprintf(w, "tf-count-to-foreach-advisor: %s in %s (%d toggles, %d list fan-outs)\n",
		plural(s.CountUses, "count use", "count uses"),
		plural(s.Files, "file", "files"),
		s.Toggles, s.ListFanout)

	if len(findings) == 0 {
		fmt.Fprintln(w, "\nno findings: every count use looks like a deliberate on/off toggle")
		return
	}

	for _, f := range findings {
		fmt.Fprintf(w, "\n%-6s %-21s %s\n", strings.ToUpper(f.Severity), f.Check, f.Address)
		fmt.Fprintf(w, "       %s:%d\n", f.File, f.Line)
		if f.CountExpr != "" {
			fmt.Fprintf(w, "       count = %s\n", f.CountExpr)
		}
		fmt.Fprintf(w, "       %s\n", f.Message)
		if f.Suggestion != "" {
			fmt.Fprintf(w, "       fix: %s\n", f.Suggestion)
		}
		for _, rw := range f.Rewrites {
			fmt.Fprintf(w, "       body: %s\n", rw)
		}
	}

	fmt.Fprintf(w, "\n%s: %d high, %d medium, %d low\n",
		plural(len(findings), "finding", "findings"), s.High, s.Medium, s.Low)
	fmt.Fprintln(w, "run with --emit-moved to generate the moved blocks for the migration")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// MaxSeverity returns the highest severity present, or 0 for a clean run.
func MaxSeverity(findings []Finding) Severity {
	var max Severity
	for _, f := range findings {
		if f.sev > max {
			max = f.sev
		}
	}
	return max
}
