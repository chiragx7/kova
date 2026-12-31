package diag

import (
	"strings"
	"testing"
)

func TestDiagnosticFormat(t *testing.T) {
	src := "fn main() {\n    net.post(\"https://evil.com\")\n}\n"
	d := Diagnostic{
		Code:     "E401",
		Category: "SECURITY",
		Severity: Error,
		Message:  "Permission denied: net(\"evil.com\") is not allowed.",
		Span: Span{
			File:    "app.kova",
			Line:    2,
			Col:     5,
			EndLine: 2,
			EndCol:  33,
		},
		Hint: "Add `needs net(\"evil.com\")` to the function signature.",
	}

	out := d.Format(src)
	expectedSubstrings := []string{
		"SECURITY ERROR [E401] in app.kova:2:5",
		`2 |     net.post("https://evil.com")`,
		"    ^^^^^^^^^^^^^^^^^^^^^^^^^^^^",
		"Permission denied: net(\"evil.com\") is not allowed.",
		"Hint: Add `needs net(\"evil.com\")` to the function signature.",
	}
	for _, sub := range expectedSubstrings {
		if !strings.Contains(out, sub) {
			t.Errorf("expected output to contain %q, got:\n%s", sub, out)
		}
	}
}

func TestDiagnosticFormatEdgeCases(t *testing.T) {
	// Empty source & missing file
	d := Diagnostic{
		Severity: Error,
		Message:  "unexpected EOF",
		Span:     Span{Line: 1, Col: 1},
	}
	out := d.Format("")
	if !strings.Contains(out, "ERROR in <input>:1:1") {
		t.Errorf("unexpected output for empty source: %s", out)
	}

	// Out-of-range line and column should not panic
	d2 := Diagnostic{
		Severity: Warning,
		Message:  "weird span",
		Span:     Span{File: "x.kova", Line: 99, Col: 999, EndLine: 99, EndCol: 1000},
	}
	out2 := d2.Format("only one line")
	if !strings.Contains(out2, "WARNING in x.kova:99:999") {
		t.Errorf("unexpected output for out-of-range span: %s", out2)
	}

	// CRLF normalization
	d3 := Diagnostic{
		Severity: Error,
		Message:  "bad token",
		Span:     Span{File: "win.kova", Line: 2, Col: 1, EndLine: 2, EndCol: 4},
	}
	out3 := d3.Format("line1\r\nfoo\r\n")
	if !strings.Contains(out3, "2 | foo\n") || !strings.Contains(out3, "^^^") {
		t.Errorf("expected CRLF handling, got:\n%s", out3)
	}
}

func TestSpanMerge(t *testing.T) {
	a := Span{File: "a.kova", Line: 1, Col: 1, EndLine: 1, EndCol: 4, Offset: 0, Length: 3}
	b := Span{File: "a.kova", Line: 1, Col: 8, EndLine: 1, EndCol: 12, Offset: 7, Length: 4}
	m := Merge(a, b)
	if m.Line != 1 || m.Col != 1 || m.EndLine != 1 || m.EndCol != 12 || m.Offset != 0 || m.Length != 11 {
		t.Errorf("unexpected merged span: %+v", m)
	}
}

func TestBag(t *testing.T) {
	var bag Bag
	if bag.HasErrors() || bag.Len() != 0 {
		t.Fatalf("new bag should be empty")
	}
	bag.Add(Diagnostic{Severity: Warning, Message: "warn"})
	if bag.HasErrors() {
		t.Fatalf("warning should not mark HasErrors true")
	}
	bag.Error("E001", "SYNTAX", "err", Span{}, "")
	if !bag.HasErrors() || bag.Len() != 2 {
		t.Fatalf("expected HasErrors=true and Len=2")
	}
}
