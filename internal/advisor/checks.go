package advisor

import (
	"fmt"
	"regexp"
	"strings"
)

// DefaultStatefulTypes are resource types where a positional renumber means a
// destroy of something that holds data or an address someone depends on.
var DefaultStatefulTypes = []string{
	"aws_db_instance",
	"aws_ebs_volume",
	"aws_s3_bucket",
	"aws_efs_file_system",
	"aws_rds_cluster",
	"aws_rds_cluster_instance",
	"aws_docdb_cluster",
	"aws_redshift_cluster",
	"aws_dynamodb_table",
	"aws_elasticache_cluster",
	"aws_elasticache_replication_group",
	"aws_fsx_lustre_file_system",
	"aws_opensearch_domain",
	"azurerm_managed_disk",
	"google_sql_database_instance",
	"kubernetes_persistent_volume_claim",
}

// StatefulSet builds the lookup used for severity, starting from the defaults
// and adding any extra types the caller passed.
func StatefulSet(extra []string) map[string]bool {
	out := map[string]bool{}
	for _, t := range DefaultStatefulTypes {
		out[t] = true
	}
	for _, t := range extra {
		t = strings.TrimSpace(t)
		if t != "" {
			out[t] = true
		}
	}
	return out
}

// Options controls which findings Analyze reports.
type Options struct {
	Only       map[string]bool
	IgnoreName *regexp.Regexp
}

func (o Options) wants(check string) bool {
	if len(o.Only) == 0 {
		return true
	}
	return o.Only[check]
}

// Analyze turns parsed resources into findings, sorted by severity.
func Analyze(m *Module, opts Options) []Finding {
	var out []Finding
	for _, r := range m.Resources {
		if opts.IgnoreName != nil && opts.IgnoreName.MatchString(r.Address) {
			continue
		}
		out = append(out, findingsFor(r, opts)...)
	}
	sortFindings(out)
	return out
}

func findingsFor(r *Resource, opts Options) []Finding {
	var out []Finding
	base := Finding{
		File:      r.File,
		Line:      r.Line,
		Address:   r.Address,
		Kind:      string(r.Kind),
		CountExpr: r.CountExpr,
	}

	switch r.Kind {
	case KindListFanout:
		if opts.wants(CheckListFanout) {
			f := base
			f.Check = CheckListFanout
			f.sev = SevMedium
			if r.Stateful {
				f.sev = SevHigh
			}
			f.Severity = f.sev.String()
			what := "a collection"
			if r.FanoutSource != "" {
				what = r.FanoutSource
			}
			f.Message = fmt.Sprintf("count fans %s out over %s, so every instance is addressed by position; removing an element renumbers the rest and Terraform plans a destroy/create for resources that did not change", r.Address, what)
			if r.Stateful {
				f.Message += fmt.Sprintf(" — %s is stateful, so that renumber destroys data", r.Type)
			}
			f.Suggestion = forEachSuggestion(r)
			f.Rewrites = eachValueRewrites(r)
			out = append(out, f)
		}
	case KindUnknown:
		if opts.wants(CheckUnclassified) {
			f := base
			f.Check = CheckUnclassified
			f.sev = SevLow
			f.Severity = f.sev.String()
			f.Message = fmt.Sprintf("could not classify the count expression on %s; check by hand whether it is an on/off toggle or a fan-out", r.Address)
			out = append(out, f)
		}
	}

	// A toggle pins count.index at 0, so indexing with it is harmless there.
	if r.Kind != KindToggle && len(r.IndexedCollections) > 0 {
		check := CheckIndexReference
		if r.BlockType == "module" {
			check = CheckNestedModule
		}
		if opts.wants(check) {
			f := base
			f.Check = check
			f.sev = SevMedium
			f.Severity = f.sev.String()
			colls := strings.Join(r.IndexedCollections, ", ")
			if check == CheckNestedModule {
				f.Message = fmt.Sprintf("module call %s uses count and feeds its inputs from %s indexed by count.index; the module's whole address space is keyed by position", r.Address, colls)
			} else {
				f.Message = fmt.Sprintf("%s indexes %s with count.index, coupling two lists by position: reorder either one and the resources silently swap attributes", r.Address, colls)
			}
			f.Suggestion = forEachSuggestion(r)
			f.Rewrites = eachValueRewrites(r)
			out = append(out, f)
		}
	}

	return out
}

func forEachSuggestion(r *Resource) string {
	switch {
	case len(r.StaticKeys) > 0 && r.FanoutSource != "":
		return fmt.Sprintf("for_each = toset(%s)  # keys: %s", r.FanoutSource, strings.Join(quoteAll(r.StaticKeys), ", "))
	case r.FanoutSource != "":
		return fmt.Sprintf("for_each = toset(%s)", r.FanoutSource)
	case len(r.IndexedCollections) > 0:
		return fmt.Sprintf("for_each = toset(%s)", r.IndexedCollections[0])
	}
	return "replace count with for_each over a collection with stable keys"
}

func eachValueRewrites(r *Resource) []string {
	if len(r.BodyRefs) == 0 {
		return nil
	}
	out := make([]string, 0, len(r.BodyRefs))
	for _, ref := range r.BodyRefs {
		out = append(out, fmt.Sprintf("%s -> each.value", ref))
	}
	return out
}

func quoteAll(ss []string) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, fmt.Sprintf("%q", s))
	}
	return out
}

// ParseOnly validates a --only list.
func ParseOnly(s string) (map[string]bool, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	valid := map[string]bool{}
	for _, c := range AllChecks() {
		valid[c] = true
	}
	out := map[string]bool{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !valid[part] {
			return nil, fmt.Errorf("unknown check %q (want one of %s)", part, strings.Join(AllChecks(), ", "))
		}
		out[part] = true
	}
	return out, nil
}
