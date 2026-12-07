package advisor

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func load(t *testing.T, dir string) *Module {
	t.Helper()
	files, err := CollectFiles([]string{filepath.Join("testdata", dir)})
	if err != nil {
		t.Fatalf("CollectFiles(%s): %v", dir, err)
	}
	m, err := Load(files, StatefulSet(nil))
	if err != nil {
		t.Fatalf("Load(%s): %v", dir, err)
	}
	return m
}

func analyze(t *testing.T, dir string) []Finding {
	t.Helper()
	return Analyze(load(t, dir), Options{})
}

// pairs renders findings as "check/severity" strings for compact assertions.
func pairs(fs []Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Check+"/"+f.Severity)
	}
	sort.Strings(out)
	return out
}

func TestFindingsPerFixture(t *testing.T) {
	cases := []struct {
		dir  string
		want []string
	}{
		// A stateless fan-out is worth fixing but will not eat data.
		{"fanout", []string{"count-list-fanout/medium"}},
		// The same expression on a database is the expensive one.
		{"stateful", []string{"count-index-reference/medium", "count-list-fanout/high"}},
		// Toggles are legitimate: no findings at all.
		{"toggle", nil},
		// Already migrated to for_each.
		{"clean", nil},
		{"module", []string{"count-list-fanout/medium", "nested-count-module/medium"}},
		{"locals", []string{"count-index-reference/medium", "count-list-fanout/high"}},
		{"static", []string{"count-index-reference/medium", "count-list-fanout/medium"}},
	}

	for _, tc := range cases {
		t.Run(tc.dir, func(t *testing.T) {
			got := pairs(analyze(t, tc.dir))
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("got %v, want %v", got, tc.want)
				}
			}
		})
	}
}

func TestToggleIsNotAFinding(t *testing.T) {
	m := load(t, "toggle")
	if len(m.Resources) != 3 {
		t.Fatalf("expected 3 count uses, got %d", len(m.Resources))
	}
	for _, r := range m.Resources {
		if r.Kind != KindToggle {
			t.Errorf("%s: classified %s, want toggle (count = %s)", r.Address, r.Kind, r.CountExpr)
		}
	}
	if fs := Analyze(m, Options{}); len(fs) != 0 {
		t.Fatalf("toggles produced findings: %v", pairs(fs))
	}
}

func TestIndexReferenceCollection(t *testing.T) {
	m := load(t, "indexref")
	if len(m.Resources) != 1 {
		t.Fatalf("expected 1 count use, got %d", len(m.Resources))
	}
	r := m.Resources[0]
	if r.Kind != KindUnknown {
		t.Errorf("count = var.instance_count should be unclassified, got %s", r.Kind)
	}
	want := []string{"var.azs", "var.names"}
	if strings.Join(r.IndexedCollections, ",") != strings.Join(want, ",") {
		t.Errorf("indexed collections = %v, want %v", r.IndexedCollections, want)
	}

	fs := Analyze(m, Options{})
	var found bool
	for _, f := range fs {
		if f.Check == CheckIndexReference {
			found = true
			if !strings.Contains(f.Message, "var.names") {
				t.Errorf("message does not name the collection: %s", f.Message)
			}
		}
	}
	if !found {
		t.Fatalf("no count-index-reference finding, got %v", pairs(fs))
	}
}

func TestStaticKeysFromVariableDefault(t *testing.T) {
	m := load(t, "static")
	r := m.Resources[0]
	if r.FanoutSource != "var.subnet_cidrs" {
		t.Fatalf("fan-out source = %q", r.FanoutSource)
	}
	want := []string{"10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"}
	if strings.Join(r.StaticKeys, ",") != strings.Join(want, ",") {
		t.Fatalf("static keys = %v, want %v", r.StaticKeys, want)
	}
}

func TestStaticKeysFromLocal(t *testing.T) {
	m := load(t, "locals")
	r := m.Resources[0]
	if r.FanoutSource != "local.regions" {
		t.Fatalf("fan-out source = %q", r.FanoutSource)
	}
	if strings.Join(r.StaticKeys, ",") != "eu-central-1,eu-west-1" {
		t.Fatalf("static keys = %v", r.StaticKeys)
	}
	// aws_ebs_volume is stateful, so this must be high.
	fs := Analyze(m, Options{Only: map[string]bool{CheckListFanout: true}})
	if len(fs) != 1 || fs[0].Severity != "high" {
		t.Fatalf("expected one high finding, got %v", pairs(fs))
	}
}

func TestUnresolvedKeysStayUnresolved(t *testing.T) {
	// fanout/main.tf declares the variable with no default.
	m := load(t, "fanout")
	if keys := m.Resources[0].StaticKeys; keys != nil {
		t.Fatalf("expected no static keys, got %v", keys)
	}
}

func TestEmitMovedGolden(t *testing.T) {
	got := EmitMoved(load(t, "static"), Options{})
	golden := filepath.Join("testdata", "golden", "static-moved.tf")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden: %v (re-run with UPDATE_GOLDEN=1)", err)
	}
	if got != string(want) {
		t.Fatalf("moved output mismatch\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
	// The acceptance criterion: one block per element, keyed by the value.
	if n := strings.Count(got, "moved {"); n != 3 {
		t.Errorf("expected 3 moved blocks, got %d", n)
	}
	if !strings.Contains(got, `to   = aws_subnet.private["10.0.2.0/24"]`) {
		t.Errorf("missing keyed destination address")
	}
}

func TestEmitMovedPlaceholderWhenKeysUnknown(t *testing.T) {
	got := EmitMoved(load(t, "fanout"), Options{})
	if strings.Contains(got, "\nmoved {") {
		t.Errorf("emitted real moved blocks for unresolvable keys:\n%s", got)
	}
	for _, want := range []string{"# TODO: var.subnet_cidrs", "#   from = aws_subnet.public[N]", "<key-for-element-N>"} {
		if !strings.Contains(got, want) {
			t.Errorf("placeholder missing %q in:\n%s", want, got)
		}
	}
}

func TestEmitMovedNothingToDo(t *testing.T) {
	got := EmitMoved(load(t, "clean"), Options{})
	if !strings.Contains(got, "Nothing to migrate") {
		t.Errorf("expected a nothing-to-do note, got:\n%s", got)
	}
}

func TestOnlyFilter(t *testing.T) {
	only, err := ParseOnly("count-list-fanout")
	if err != nil {
		t.Fatal(err)
	}
	fs := Analyze(load(t, "stateful"), Options{Only: only})
	if len(fs) != 1 || fs[0].Check != CheckListFanout {
		t.Fatalf("got %v", pairs(fs))
	}
	if _, err := ParseOnly("count-list-fanout,nope"); err == nil {
		t.Fatal("expected an error for an unknown check")
	}
}

func TestIgnoreName(t *testing.T) {
	re := regexp.MustCompile(`^aws_db_instance\.`)
	if fs := Analyze(load(t, "stateful"), Options{IgnoreName: re}); len(fs) != 0 {
		t.Fatalf("ignored address still reported: %v", pairs(fs))
	}
}

func TestJSONReportShape(t *testing.T) {
	m := load(t, "stateful")
	fs := Analyze(m, Options{})
	var buf bytes.Buffer
	if err := WriteJSON(&buf, m, fs); err != nil {
		t.Fatal(err)
	}
	var out struct {
		Tool    string `json:"tool"`
		Summary struct {
			High       int `json:"high"`
			ListFanout int `json:"list_fanouts"`
		} `json:"summary"`
		Findings []map[string]any `json:"findings"`
	}
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, buf.String())
	}
	if len(out.Findings) != len(fs) {
		t.Fatalf("got %d finding objects, want %d", len(out.Findings), len(fs))
	}
	if out.Summary.High != 1 || out.Summary.ListFanout != 1 {
		t.Errorf("summary = %+v", out.Summary)
	}
	for _, f := range out.Findings {
		for _, k := range []string{"check", "severity", "file", "line", "address", "message"} {
			if _, ok := f[k]; !ok {
				t.Errorf("finding object missing %q: %v", k, f)
			}
		}
	}
}

func TestJSONCleanRunIsAnEmptyArray(t *testing.T) {
	m := load(t, "clean")
	var buf bytes.Buffer
	if err := WriteJSON(&buf, m, Analyze(m, Options{})); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"findings": []`) {
		t.Errorf("clean run should emit an empty array, got:\n%s", buf.String())
	}
}

func TestSeverityGate(t *testing.T) {
	high := Analyze(load(t, "stateful"), Options{})
	medium := Analyze(load(t, "fanout"), Options{})

	if MaxSeverity(high) != SevHigh {
		t.Errorf("stateful fixture max severity = %s", MaxSeverity(high))
	}
	if MaxSeverity(medium) != SevMedium {
		t.Errorf("fanout fixture max severity = %s", MaxSeverity(medium))
	}
	if MaxSeverity(nil) != 0 {
		t.Errorf("clean run should have no severity")
	}
	if MaxSeverity(medium) >= SevHigh {
		t.Errorf("--fail-on high must not trip on a medium-only run")
	}
}

func TestParseSeverity(t *testing.T) {
	for in, want := range map[string]Severity{"low": SevLow, "MEDIUM": SevMedium, " high ": SevHigh} {
		got, err := ParseSeverity(in)
		if err != nil || got != want {
			t.Errorf("ParseSeverity(%q) = %v, %v", in, got, err)
		}
	}
	if _, err := ParseSeverity("critical"); err == nil {
		t.Error("expected an error for an unknown severity")
	}
}

func TestCollectFilesSkipsTerraformDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte("# empty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.md"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(dir, ".terraform", "modules")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "vendored.tf"), []byte("# vendored\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := CollectFiles([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || filepath.Base(got[0]) != "main.tf" {
		t.Fatalf("got %v, want just main.tf", got)
	}

	// Pointing at .terraform explicitly is a deliberate choice, so honour it.
	if got, err := CollectFiles([]string{filepath.Join(dir, ".terraform")}); err != nil || len(got) != 1 {
		t.Errorf("explicit .terraform path = %v, %v", got, err)
	}

	empty := t.TempDir()
	if _, err := CollectFiles([]string{empty}); err == nil {
		t.Error("expected an error when no .tf files are found")
	}
}

func TestLoadRejectsBrokenHCL(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "broken.tf")
	if err := os.WriteFile(p, []byte("resource \"aws_subnet\" \"a\" {\n  count = \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load([]string{p}, StatefulSet(nil)); err == nil {
		t.Fatal("expected a parse error")
	}
}

func TestStatefulSetIsExtensible(t *testing.T) {
	s := StatefulSet([]string{"acme_widget", ""})
	if !s["acme_widget"] || !s["aws_db_instance"] {
		t.Fatalf("stateful set = %v", s)
	}
}

func TestTableOutputMentionsTheFix(t *testing.T) {
	m := load(t, "static")
	var buf bytes.Buffer
	WriteTable(&buf, m, Analyze(m, Options{}))
	out := buf.String()
	for _, want := range []string{"MEDIUM", "for_each = toset(var.subnet_cidrs)", "--emit-moved"} {
		if !strings.Contains(out, want) {
			t.Errorf("table output missing %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "each.value") {
		t.Errorf("table output should suggest the body rewrite:\n%s", out)
	}
}

func TestTableOutputCleanRun(t *testing.T) {
	m := load(t, "clean")
	var buf bytes.Buffer
	WriteTable(&buf, m, Analyze(m, Options{}))
	if !strings.Contains(buf.String(), "no findings") {
		t.Errorf("got:\n%s", buf.String())
	}
}
