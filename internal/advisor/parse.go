package advisor

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// Module is the result of parsing a set of .tf files. Parsing is offline:
// no terraform init, no provider schemas, no state.
type Module struct {
	Files     []string
	Resources []*Resource

	varDefaults map[string]hclsyntax.Expression
	locals      map[string]hclsyntax.Expression
	src         map[string][]byte
}

// skipDirs are never walked when a directory is given to --from-files.
var skipDirs = map[string]bool{
	".terraform":        true,
	".git":              true,
	".external_modules": true,
}

// CollectFiles expands the --from-files inputs into a sorted list of .tf files.
// Directories are walked recursively; .terraform and .git are skipped.
func CollectFiles(inputs []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if !strings.HasSuffix(p, ".tf") {
			return
		}
		if strings.HasSuffix(p, ".tf.json") {
			return
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, in := range inputs {
		in = strings.TrimSpace(in)
		if in == "" {
			continue
		}
		st, err := os.Stat(in)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			add(in)
			continue
		}
		err = filepath.WalkDir(in, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if p != in && skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			add(p)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil, fmt.Errorf("no .tf files found in %s", strings.Join(inputs, ", "))
	}
	return out, nil
}

// Load parses the given .tf files and extracts every resource and module block
// that carries a count argument, plus the variable defaults and locals needed
// to resolve fan-out keys.
func Load(files []string, statefulTypes map[string]bool) (*Module, error) {
	m := &Module{
		Files:       files,
		varDefaults: map[string]hclsyntax.Expression{},
		locals:      map[string]hclsyntax.Expression{},
		src:         map[string][]byte{},
	}
	p := hclparse.NewParser()

	type pending struct {
		file string
		body *hclsyntax.Body
	}
	var bodies []pending

	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		m.src[f] = b
		file, diags := p.ParseHCL(b, f)
		if diags.HasErrors() {
			return nil, fmt.Errorf("%s: %s", f, diags.Error())
		}
		body, ok := file.Body.(*hclsyntax.Body)
		if !ok {
			return nil, fmt.Errorf("%s: unexpected body type", f)
		}
		bodies = append(bodies, pending{file: f, body: body})
	}

	// First pass: variable defaults and locals, so fan-out keys resolve
	// regardless of file order.
	for _, pb := range bodies {
		for _, blk := range pb.body.Blocks {
			switch blk.Type {
			case "variable":
				if len(blk.Labels) != 1 {
					continue
				}
				if def, ok := blk.Body.Attributes["default"]; ok {
					m.varDefaults[blk.Labels[0]] = def.Expr
				}
			case "locals":
				for name, attr := range blk.Body.Attributes {
					m.locals[name] = attr.Expr
				}
			}
		}
	}

	// Second pass: the blocks we actually judge.
	for _, pb := range bodies {
		for _, blk := range pb.body.Blocks {
			if blk.Type != "resource" && blk.Type != "module" {
				continue
			}
			countAttr, ok := blk.Body.Attributes["count"]
			if !ok {
				continue
			}
			r := &Resource{
				BlockType: blk.Type,
				File:      pb.file,
				Line:      countAttr.SrcRange.Start.Line,
			}
			switch blk.Type {
			case "resource":
				if len(blk.Labels) != 2 {
					continue
				}
				r.Type, r.Name = blk.Labels[0], blk.Labels[1]
				r.Address = r.Type + "." + r.Name
			case "module":
				if len(blk.Labels) != 1 {
					continue
				}
				r.Name = blk.Labels[0]
				r.Address = "module." + r.Name
			}
			r.Stateful = statefulTypes[r.Type]
			r.CountExpr = m.exprText(pb.file, countAttr.Expr)
			r.Kind, r.FanoutSource = classifyCount(countAttr.Expr)
			if r.Kind == KindListFanout {
				r.StaticKeys = m.staticKeys(r.FanoutSource, countAttr.Expr)
			}
			r.IndexedCollections, r.BodyRefs = m.countIndexUses(pb.file, blk.Body)
			m.Resources = append(m.Resources, r)
		}
	}

	sort.SliceStable(m.Resources, func(i, j int) bool {
		if m.Resources[i].File != m.Resources[j].File {
			return m.Resources[i].File < m.Resources[j].File
		}
		return m.Resources[i].Line < m.Resources[j].Line
	})
	return m, nil
}

// exprText returns the original source text of an expression, so findings quote
// what the author wrote instead of a reconstruction.
func (m *Module) exprText(file string, e hclsyntax.Expression) string {
	rng := e.Range()
	b := m.src[file]
	if rng.Start.Byte < 0 || rng.End.Byte > len(b) || rng.Start.Byte >= rng.End.Byte {
		return ""
	}
	return strings.TrimSpace(string(b[rng.Start.Byte:rng.End.Byte]))
}

// classifyCount decides whether a count expression is a harmless toggle, a list
// fan-out that should be for_each, or something it cannot judge.
func classifyCount(e hclsyntax.Expression) (CountKind, string) {
	e = unwrap(e)

	if src, ok := fanoutSource(e); ok {
		return KindListFanout, src
	}

	switch ex := e.(type) {
	case *hclsyntax.LiteralValueExpr:
		if isZeroOrOne(ex.Val) {
			return KindToggle, ""
		}
	case *hclsyntax.ConditionalExpr:
		t, f := unwrap(ex.TrueResult), unwrap(ex.FalseResult)
		if literalZeroOrOne(t) && literalZeroOrOne(f) {
			return KindToggle, ""
		}
	}
	return KindUnknown, ""
}

// fanoutSource reports whether the expression counts the elements of a
// collection, and from which collection.
func fanoutSource(e hclsyntax.Expression) (string, bool) {
	var src string
	found := false
	walk(e, func(n hclsyntax.Node) {
		if found {
			return
		}
		switch ex := n.(type) {
		case *hclsyntax.FunctionCallExpr:
			if ex.Name != "length" || len(ex.Args) != 1 {
				return
			}
			found = true
			if t, ok := traversalOf(ex.Args[0]); ok {
				src = t
			}
		case *hclsyntax.SplatExpr:
			found = true
			if t, ok := traversalOf(ex.Source); ok {
				src = t
			}
		}
	})
	return src, found
}

// countIndexUses finds body expressions that index a collection with
// count.index, which couples two lists by position.
func (m *Module) countIndexUses(file string, body *hclsyntax.Body) ([]string, []string) {
	colls := map[string]bool{}
	refs := map[string]bool{}

	record := func(coll hclsyntax.Expression, whole hclsyntax.Expression) {
		if t, ok := traversalOf(coll); ok {
			colls[t] = true
		}
		if txt := m.exprText(file, whole); txt != "" {
			refs[txt] = true
		}
	}

	var scan func(e hclsyntax.Expression)
	scan = func(e hclsyntax.Expression) {
		walk(e, func(n hclsyntax.Node) {
			switch ex := n.(type) {
			case *hclsyntax.IndexExpr:
				if usesCountIndex(ex.Key) {
					record(ex.Collection, ex)
				}
			case *hclsyntax.FunctionCallExpr:
				if ex.Name == "element" && len(ex.Args) == 2 && usesCountIndex(ex.Args[1]) {
					record(ex.Args[0], ex)
				}
			}
		})
	}

	for name, attr := range body.Attributes {
		if name == "count" {
			continue
		}
		scan(attr.Expr)
	}
	for _, blk := range body.Blocks {
		sub, subRefs := m.countIndexUses(file, blk.Body)
		for _, c := range sub {
			colls[c] = true
		}
		for _, r := range subRefs {
			refs[r] = true
		}
	}
	return sortedKeys(colls), sortedKeys(refs)
}

func usesCountIndex(e hclsyntax.Expression) bool {
	hit := false
	walk(e, func(n hclsyntax.Node) {
		if t, ok := n.(*hclsyntax.ScopeTraversalExpr); ok {
			if s, ok := traversalOf(t); ok && s == "count.index" {
				hit = true
			}
		}
	})
	return hit
}

// staticKeys resolves the fan-out list to its element strings when it is a
// static list literal, either inline or as a variable default / local value.
func (m *Module) staticKeys(source string, countExpr hclsyntax.Expression) []string {
	if source == "" {
		// length(["a", "b"]) — the literal is right there in the count.
		var keys []string
		walk(countExpr, func(n hclsyntax.Node) {
			if keys != nil {
				return
			}
			if t, ok := n.(*hclsyntax.TupleConsExpr); ok {
				keys = stringTuple(t)
			}
		})
		return keys
	}
	var expr hclsyntax.Expression
	switch {
	case strings.HasPrefix(source, "var."):
		expr = m.varDefaults[strings.TrimPrefix(source, "var.")]
	case strings.HasPrefix(source, "local."):
		expr = m.locals[strings.TrimPrefix(source, "local.")]
	}
	if expr == nil {
		return nil
	}
	expr = unwrap(expr)
	// toset([...]) / tolist([...]) wrappers are common in defaults.
	if call, ok := expr.(*hclsyntax.FunctionCallExpr); ok && len(call.Args) == 1 {
		switch call.Name {
		case "toset", "tolist", "compact":
			expr = unwrap(call.Args[0])
		}
	}
	if t, ok := expr.(*hclsyntax.TupleConsExpr); ok {
		return stringTuple(t)
	}
	return nil
}

// stringTuple returns the elements of a tuple when every element is a plain
// string literal, and nil otherwise.
func stringTuple(t *hclsyntax.TupleConsExpr) []string {
	out := make([]string, 0, len(t.Exprs))
	for _, e := range t.Exprs {
		s, ok := literalString(e)
		if !ok {
			return nil
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func literalString(e hclsyntax.Expression) (string, bool) {
	switch ex := unwrap(e).(type) {
	case *hclsyntax.LiteralValueExpr:
		if ex.Val.Type() == cty.String && !ex.Val.IsNull() {
			return ex.Val.AsString(), true
		}
	case *hclsyntax.TemplateExpr:
		if len(ex.Parts) == 1 {
			return literalString(ex.Parts[0])
		}
	}
	return "", false
}

func literalZeroOrOne(e hclsyntax.Expression) bool {
	lit, ok := unwrap(e).(*hclsyntax.LiteralValueExpr)
	return ok && isZeroOrOne(lit.Val)
}

func isZeroOrOne(v cty.Value) bool {
	if v.IsNull() || v.Type() != cty.Number {
		return false
	}
	bf := v.AsBigFloat()
	f, _ := bf.Float64()
	return f == 0 || f == 1
}

func unwrap(e hclsyntax.Expression) hclsyntax.Expression {
	for {
		p, ok := e.(*hclsyntax.ParenthesesExpr)
		if !ok {
			return e
		}
		e = p.Expression
	}
}

func traversalOf(e hclsyntax.Expression) (string, bool) {
	switch ex := unwrap(e).(type) {
	case *hclsyntax.ScopeTraversalExpr:
		return traversalString(ex.Traversal), true
	case *hclsyntax.RelativeTraversalExpr:
		inner, ok := traversalOf(ex.Source)
		if !ok {
			return "", false
		}
		return inner + traversalString(ex.Traversal), true
	}
	return "", false
}

func traversalString(t hcl.Traversal) string {
	var sb strings.Builder
	for _, step := range t {
		switch s := step.(type) {
		case hcl.TraverseRoot:
			sb.WriteString(s.Name)
		case hcl.TraverseAttr:
			sb.WriteString(".")
			sb.WriteString(s.Name)
		case hcl.TraverseIndex:
			sb.WriteString("[")
			if s.Key.Type() == cty.String {
				sb.WriteString(fmt.Sprintf("%q", s.Key.AsString()))
			} else {
				sb.WriteString(s.Key.GoString())
			}
			sb.WriteString("]")
		}
	}
	return sb.String()
}

type nodeWalker struct {
	fn func(hclsyntax.Node)
}

func (w nodeWalker) Enter(n hclsyntax.Node) hcl.Diagnostics {
	w.fn(n)
	return nil
}

func (w nodeWalker) Exit(hclsyntax.Node) hcl.Diagnostics { return nil }

func walk(n hclsyntax.Node, fn func(hclsyntax.Node)) {
	if n == nil {
		return
	}
	hclsyntax.Walk(n, nodeWalker{fn: fn})
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
