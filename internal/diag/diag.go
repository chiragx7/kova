package diag

import (
	"fmt"
	"strings"
)

// Severity represents the severity level of a compiler diagnostic.
type Severity int

const (
	Error Severity = iota
	Warning
)

func (s Severity) String() string {
	switch s {
	case Error:
		return "ERROR"
	case Warning:
		return "WARNING"
	default:
		return "UNKNOWN"
	}
}

// Span represents a source location range (1-indexed lines and columns).
type Span struct {
	File    string
	Line    int
	Col     int
	EndLine int
	EndCol  int
	Offset  int
	Length  int
}

// Merge combines two spans into one spanning from start of a to end of b.
func Merge(a, b Span) Span {
	if a.File == "" {
		return b
	}
	if b.File == "" {
		return a
	}
	endOffset := b.Offset + b.Length
	length := endOffset - a.Offset
	if length < 0 {
		length = a.Length
	}
	return Span{
		File:    a.File,
		Line:    a.Line,
		Col:     a.Col,
		EndLine: b.EndLine,
		EndCol:  b.EndCol,
		Offset:  a.Offset,
		Length:  length,
	}
}

// Diagnostic represents a structured compiler error or warning.
type Diagnostic struct {
	Code     string
	Category string // e.g. "SYNTAX", "TYPE", "SECURITY", "OWNERSHIP"
	Severity Severity
	Message  string
	Span     Span
	Hint     string
}

// Format renders a human-friendly diagnostic with source context.
func (d Diagnostic) Format(source string) string {
	var b strings.Builder

	prefix := d.Severity.String()
	if d.Category != "" {
		prefix = d.Category + " " + prefix
	}
	if d.Code != "" {
		fmt.Fprintf(&b, "%s [%s]", prefix, d.Code)
	} else {
		fmt.Fprintf(&b, "%s", prefix)
	}

	if d.Span.File != "" || d.Span.Line > 0 {
		file := d.Span.File
		if file == "" {
			file = "<input>"
		}
		fmt.Fprintf(&b, " in %s:%d:%d", file, d.Span.Line, d.Span.Col)
	}
	b.WriteByte('\n')

	if source != "" && d.Span.Line > 0 {
		lines := strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\n")
		if d.Span.Line <= len(lines) {
			srcLine := lines[d.Span.Line-1]
			lineNumStr := fmt.Sprintf("%d", d.Span.Line)
			pad := strings.Repeat(" ", len(lineNumStr))

			fmt.Fprintf(&b, "  %s | %s\n", lineNumStr, srcLine)

			col := d.Span.Col
			if col < 1 {
				col = 1
			}
			// Clamp caret offset to line length + 1 (for EOF errors)
			if col > len(srcLine)+1 {
				col = len(srcLine) + 1
			}

			width := 1
			if d.Span.EndLine == d.Span.Line && d.Span.EndCol > d.Span.Col {
				width = d.Span.EndCol - d.Span.Col
			} else if d.Span.Length > 1 && d.Span.EndLine == d.Span.Line {
				width = d.Span.Length
			}
			if width < 1 {
				width = 1
			}

			caretPad := strings.Repeat(" ", col-1)
			carets := strings.Repeat("^", width)
			fmt.Fprintf(&b, "  %s | %s%s\n", pad, caretPad, carets)
		}
	}

	fmt.Fprintf(&b, "  %s", d.Message)
	if d.Hint != "" {
		fmt.Fprintf(&b, "\n  Hint: %s", d.Hint)
	}
	return b.String()
}

// Bag collects diagnostics during compilation.
type Bag struct {
	items []Diagnostic
}

func (b *Bag) Add(d Diagnostic) {
	b.items = append(b.items, d)
}

func (b *Bag) Error(code, category, msg string, span Span, hint string) {
	b.Add(Diagnostic{
		Code:     code,
		Category: category,
		Severity: Error,
		Message:  msg,
		Span:     span,
		Hint:     hint,
	})
}

func (b *Bag) HasErrors() bool {
	for _, d := range b.items {
		if d.Severity == Error {
			return true
		}
	}
	return false
}

func (b *Bag) All() []Diagnostic {
	return b.items
}

func (b *Bag) Len() int {
	return len(b.items)
}
