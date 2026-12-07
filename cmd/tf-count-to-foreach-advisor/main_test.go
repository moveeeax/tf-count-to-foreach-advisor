package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func example(name string) string {
	return filepath.Join("..", "..", "examples", name)
}

func exec(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestCleanModuleExitsZero(t *testing.T) {
	code, out, _ := exec(t, "--from-files", example("migrated"))
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	if !strings.Contains(out, "no findings") {
		t.Errorf("got:\n%s", out)
	}
}

func TestSeverityGateExitCodes(t *testing.T) {
	cases := []struct {
		name   string
		args   []string
		expect int
	}{
		{"default gate trips on the example module", []string{"--from-files", example("positional")}, 1},
		{"fail-on high trips on the db instance", []string{"--from-files", example("positional"), "--fail-on", "high"}, 1},
		{"fail-on high ignores medium-only findings", []string{
			"--from-files", example("positional"),
			"--ignore-name", `^aws_db_instance\.`,
			"--fail-on", "high",
		}, 0},
		{"fail-on none always exits zero", []string{"--from-files", example("positional"), "--fail-on", "none"}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errb := exec(t, tc.args...)
			if code != tc.expect {
				t.Fatalf("exit %d, want %d\nstdout:\n%s\nstderr:\n%s", code, tc.expect, out, errb)
			}
		})
	}
}

func TestToggleIsNotReported(t *testing.T) {
	_, out, _ := exec(t, "--from-files", example("positional"), "--fail-on", "none")
	if strings.Contains(out, "aws_flow_log.vpc") {
		t.Errorf("the toggle should not be reported:\n%s", out)
	}
	if !strings.Contains(out, "1 toggles") {
		t.Errorf("summary should count the toggle:\n%s", out)
	}
}

func TestJSONOutput(t *testing.T) {
	code, out, _ := exec(t, "--from-files", example("positional"), "--json", "--only", "count-list-fanout")
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	var rep struct {
		Findings []struct {
			Check    string `json:"check"`
			Severity string `json:"severity"`
			Address  string `json:"address"`
			Line     int    `json:"line"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if len(rep.Findings) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(rep.Findings), rep.Findings)
	}
	if rep.Findings[0].Severity != "high" || rep.Findings[0].Address != "aws_db_instance.shard" {
		t.Errorf("highest severity should sort first: %+v", rep.Findings[0])
	}
	if rep.Findings[0].Line == 0 {
		t.Error("findings need a line number")
	}
}

func TestEmitMoved(t *testing.T) {
	code, out, _ := exec(t, "--from-files", example("positional"), "--emit-moved")
	if code != 0 {
		t.Fatalf("exit %d, want 0", code)
	}
	for _, want := range []string{
		`to   = aws_subnet.private["10.0.1.0/24"]`,
		`to   = aws_db_instance.shard["orders"]`,
		`from = aws_db_instance.shard[1]`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "aws_flow_log") {
		t.Errorf("a toggle needs no moved block:\n%s", out)
	}
}

func TestUsageErrors(t *testing.T) {
	cases := [][]string{
		{"--from-files", example("positional"), "--fail-on", "critical"},
		{"--from-files", example("positional"), "--only", "no-such-check"},
		{"--from-files", example("positional"), "--format", "yaml"},
		{"--from-files", example("positional"), "--ignore-name", "([unclosed"},
		{"--from-files", "/nonexistent/path/for/tests"},
		{"--from-files", example("positional"), "stray-arg"},
	}
	for _, args := range cases {
		code, _, errb := exec(t, args...)
		if code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
		if !strings.Contains(errb, "error:") {
			t.Errorf("%v: no error on stderr: %q", args, errb)
		}
	}
}

func TestVersion(t *testing.T) {
	code, out, _ := exec(t, "--version")
	if code != 0 || !strings.Contains(out, version) {
		t.Fatalf("exit %d, out %q", code, out)
	}
}

func TestHelpListsEveryFlag(t *testing.T) {
	code, _, errb := exec(t, "--help")
	if code != 0 {
		// flag.ContinueOnError returns ErrHelp, which run() maps to 2.
		if code != 2 {
			t.Fatalf("exit %d", code)
		}
	}
	for _, flagName := range []string{
		"--from-files", "--emit-moved", "--json", "--format", "--only",
		"--ignore-name", "--fail-on", "--stateful-types", "--version",
	} {
		if !strings.Contains(errb, flagName) {
			t.Errorf("usage text missing %s", flagName)
		}
	}
}

func TestStatefulTypesFlagRaisesSeverity(t *testing.T) {
	// aws_subnet is stateless by default, so the subnet fan-out is medium.
	code, _, _ := exec(t, "--from-files", example("positional"),
		"--ignore-name", `^aws_db_instance\.`, "--fail-on", "high")
	if code != 0 {
		t.Fatalf("exit %d, want 0", code)
	}
	// Declaring it stateful promotes the same finding to high.
	code, out, _ := exec(t, "--from-files", example("positional"),
		"--ignore-name", `^aws_db_instance\.`, "--fail-on", "high",
		"--stateful-types", "aws_subnet")
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, out)
	}
}
