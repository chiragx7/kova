package codegen

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"kova/internal/diag"
	"kova/internal/parser"
	"kova/internal/perms"
	"kova/internal/types"
)

// Type-matrix differential test.
//
// Invariant: for EVERY generated program, Kova must either
//   (a) reject it with a clean Kova diagnostic, or
//   (b) generate C11 that GCC accepts with all warnings fatal.
// A GCC failure, a codegen error, or a panic means the type checker accepted a program
// the backend cannot build — exactly the class of bug external reviewers kept finding.

type tmType struct {
	syntax string // Kova type syntax
	value  string // a Kova expression producing a value of this type
}

const tmPrelude = `struct P { x: Int }
enum E { A, B }
enum Q { V(Int), N }
`

func tmBaseTypes() []tmType {
	return []tmType{
		{"Int", "1"},
		{"Float", "1.5"},
		{"Bool", "true"},
		{"String", `"s"`},
		{"P", "P { x: 1 }"},
		{"E", "E.A"},
		{"Q", "Q.V(1)"},
	}
}

func tmWrap(t tmType) []tmType {
	return []tmType{
		{"List<" + t.syntax + ">", "[" + t.value + "]"},
		{"Option<" + t.syntax + ">", "Some(" + t.value + ")"},
		{"Result<" + t.syntax + ", String>", "Ok(" + t.value + ")"},
	}
}

func tmAllTypes() []tmType {
	base := tmBaseTypes()
	all := append([]tmType{}, base...)
	var d1 []tmType
	for _, b := range base {
		d1 = append(d1, tmWrap(b)...)
	}
	all = append(all, d1...)
	for _, t := range d1 {
		all = append(all, tmWrap(t)...)
	}
	// Map<K, V> as a value type (constructed through a helper function)
	for _, b := range base {
		all = append(all, tmType{"Map<String, " + b.syntax + ">", ""})
	}
	return all
}

// tmPrograms returns (opName -> program) for type t.
func tmPrograms(t tmType) map[string]string {
	T, v := t.syntax, t.value
	extra := ""
	if strings.HasPrefix(T, "Map<") {
		// Build a map value through a helper so every op can use `mk()` as the value expression
		valT := strings.TrimSuffix(strings.TrimPrefix(T, "Map<String, "), ">")
		sample := ""
		for _, b := range tmBaseTypes() {
			if b.syntax == valT {
				sample = b.value
			}
		}
		extra = fmt.Sprintf("fn mk() -> %s {\n    let mut m: %s = Map::new()\n    m.set(\"k\", %s)\n    return m\n}\n", T, T, sample)
		v = "mk()"
	}
	p := func(decls, body string) string {
		return tmPrelude + extra + decls + "fn main() {\n" + body + "\n}\n"
	}
	return map[string]string{
		"let_annotated": p("", fmt.Sprintf("    let x: %s = %s\n    let y = x", T, v)),
		"param_return":  p(fmt.Sprintf("fn id(a: %s) -> %s { return a }\n", T, T), fmt.Sprintf("    let y = id(%s)", v)),
		"mut_param":     p(fmt.Sprintf("fn m(mut a: %s) { let b = a }\n", T), fmt.Sprintf("    let mut x: %s = %s\n    m(x)", T, v)),
		"struct_field":  p(fmt.Sprintf("struct H { f: %s }\n", T), fmt.Sprintf("    let h = H { f: %s }\n    let g = h.f", v)),
		"list_literal":  p("", fmt.Sprintf("    let xs = [%s, %s]\n    let e = xs[0]\n    let n = xs.len()", v, v)),
		"list_push":     p("", fmt.Sprintf("    let mut ys: List<%s> = []\n    ys.push(%s)", T, v)),
		"option_match":  p("", fmt.Sprintf("    let o = Some(%s)\n    let r = match o {\n        Some(z) => 1\n        None => 0\n    }", v)),
		"result_return": p(fmt.Sprintf("fn r() -> Result<%s, String> { return Ok(%s) }\n", T, v), "    let k = match r() {\n        Ok(z) => 1\n        Err(e) => 0\n    }"),
		"equality":      p("", fmt.Sprintf("    let b = %s == %s", v, v)),
		"match_wild":    p("", fmt.Sprintf("    let r = match %s {\n        _ => 1\n    }", v)),
		"reassign":      p("", fmt.Sprintf("    let mut x: %s = %s\n    x = %s", T, v, v)),
		"for_loop":      p("", fmt.Sprintf("    for z in [%s] {\n        let w = z\n    }", v)),
		"enum_payload":  p(fmt.Sprintf("enum W { C(%s), D }\n", T), fmt.Sprintf("    let w = W.C(%s)\n    let r = match w {\n        C(z) => 1\n        D => 0\n    }", v)),
		"option_none":   p(fmt.Sprintf("fn o() -> Option<%s> { return None }\n", T), "    let r = match o() {\n        Some(z) => 1\n        None => 0\n    }"),
	}
}

type tmOutcome struct {
	key      string
	rejected bool
	failure  string
}

func tmRun(src string) (rejected bool, failure string) {
	defer func() {
		if r := recover(); r != nil {
			failure = fmt.Sprintf("PANIC: %v", r)
		}
	}()
	var diags diag.Bag
	prog := parser.Parse("tm.kova", src, &diags)
	if diags.HasErrors() {
		return true, ""
	}
	info := types.Check(prog, &diags)
	if diags.HasErrors() {
		return true, ""
	}
	permRes := perms.Verify(prog, nil, &diags)
	if diags.HasErrors() {
		return true, ""
	}
	cSrc, err := GenerateC11(prog, info, permRes)
	if err != nil {
		return false, "CODEGEN ERROR: " + err.Error()
	}
	dir, err := os.MkdirTemp("", "kova-tm-")
	if err != nil {
		return false, "tempdir: " + err.Error()
	}
	defer os.RemoveAll(dir)
	cPath := filepath.Join(dir, "m.c")
	if err := os.WriteFile(cPath, []byte(cSrc), 0644); err != nil {
		return false, "write: " + err.Error()
	}
	cmd := exec.Command("gcc", "-std=c11", "-fsyntax-only",
		"-Wall", "-Wextra", "-Werror",
		"-Wno-unused-variable", "-Wno-unused-parameter", "-Wno-unused-but-set-variable",
		"-Wno-unused-value", "-Wno-tautological-compare", "-Wno-infinite-recursion",
		cPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		lines := strings.Split(string(out), "\n")
		first := ""
		for _, l := range lines {
			if strings.Contains(l, "error") {
				first = strings.TrimSpace(l)
				break
			}
		}
		return false, "GCC: " + first
	}
	return false, ""
}

func TestTypeMatrixCheckerBackendAgreement(t *testing.T) {
	if testing.Short() {
		t.Skip("type matrix is long-running; skipped in -short mode")
	}
	type job struct{ key, src string }
	var jobs []job
	for _, ty := range tmAllTypes() {
		for op, src := range tmPrograms(ty) {
			jobs = append(jobs, job{ty.syntax + " :: " + op, src})
		}
	}

	results := make([]tmOutcome, len(jobs))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, j := range jobs {
		wg.Add(1)
		go func(i int, j job) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			rej, fail := tmRun(j.src)
			results[i] = tmOutcome{key: j.key, rejected: rej, failure: fail}
		}(i, j)
	}
	wg.Wait()

	var failures []string
	accepted, rejected := 0, 0
	for i, r := range results {
		switch {
		case r.failure != "":
			failures = append(failures, r.key+"\n    "+r.failure+"\n--- program ---\n"+jobs[i].src)
		case r.rejected:
			rejected++
		default:
			accepted++
		}
	}
	sort.Strings(failures)
	t.Logf("type matrix: %d programs, %d compiled cleanly, %d cleanly rejected, %d BUGS", len(results), accepted, rejected, len(failures))
	if len(failures) > 0 {
		max := len(failures)
		if max > 40 {
			max = 40
		}
		t.Fatalf("%d checker/backend disagreements (showing %d):\n\n%s", len(failures), max, strings.Join(failures[:max], "\n\n"))
	}
}
