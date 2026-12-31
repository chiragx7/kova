package lexer

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"kova/internal/diag"
)

// Lexer tokenizes Kova source code with full UTF-8 safety and exact spans.
type Lexer struct {
	file   string
	src    string
	offset int
	line   int
	col    int
	diags  *diag.Bag
}

// New creates a new Lexer for the given file and source text.
func New(file, src string, diags *diag.Bag) *Lexer {
	if diags == nil {
		diags = &diag.Bag{}
	}
	return &Lexer{
		file:  file,
		src:   src,
		line:  1,
		col:   1,
		diags: diags,
	}
}

// Tokenize scans the entire input and returns all tokens ending with EOF.
func (l *Lexer) Tokenize() []Token {
	var tokens []Token
	for {
		tok := l.NextToken()
		tokens = append(tokens, tok)
		if tok.Type == EOF {
			break
		}
	}
	return tokens
}

func (l *Lexer) peek() (rune, int) {
	if l.offset >= len(l.src) {
		return 0, 0
	}
	return utf8.DecodeRuneInString(l.src[l.offset:])
}

func (l *Lexer) peekNextByte() byte {
	if l.offset+1 >= len(l.src) {
		return 0
	}
	return l.src[l.offset+1]
}

func (l *Lexer) advance() rune {
	if l.offset >= len(l.src) {
		return 0
	}
	r, size := utf8.DecodeRuneInString(l.src[l.offset:])
	l.offset += size
	if r == '\n' {
		l.line++
		l.col = 1
	} else {
		l.col++
	}
	return r
}

func (l *Lexer) makeSpan(startLine, startCol, startOffset int) diag.Span {
	return diag.Span{
		File:    l.file,
		Line:    startLine,
		Col:     startCol,
		EndLine: l.line,
		EndCol:  l.col,
		Offset:  startOffset,
		Length:  l.offset - startOffset,
	}
}

func (l *Lexer) skipSpacesAndComments() {
	for l.offset < len(l.src) {
		r, _ := l.peek()
		if r == ' ' || r == '\t' || r == '\r' {
			l.advance()
			continue
		}
		// Single-line comment: // ...
		if r == '/' && l.peekNextByte() == '/' {
			for l.offset < len(l.src) {
				ch, _ := l.peek()
				if ch == '\n' {
					break
				}
				l.advance()
			}
			continue
		}
		// Nested block comment: /* ... */
		if r == '/' && l.peekNextByte() == '*' {
			startLine, startCol, startOff := l.line, l.col, l.offset
			l.advance() // '/'
			l.advance() // '*'
			depth := 1
			for l.offset < len(l.src) && depth > 0 {
				ch, _ := l.peek()
				if ch == '/' && l.peekNextByte() == '*' {
					l.advance()
					l.advance()
					depth++
				} else if ch == '*' && l.peekNextByte() == '/' {
					l.advance()
					l.advance()
					depth--
				} else {
					l.advance()
				}
			}
			if depth > 0 {
				l.diags.Error(
					"E002",
					"SYNTAX",
					"Unterminated block comment.",
					l.makeSpan(startLine, startCol, startOff),
					"Close the block comment with `*/`.",
				)
			}
			continue
		}
		break
	}
}

// NextToken returns the next lexical token.
func (l *Lexer) NextToken() Token {
	l.skipSpacesAndComments()

	startLine, startCol, startOff := l.line, l.col, l.offset

	if l.offset >= len(l.src) {
		return Token{Type: EOF, Literal: "", Span: l.makeSpan(startLine, startCol, startOff)}
	}

	r, size := l.peek()
	if r == utf8.RuneError && size == 1 {
		l.advance()
		span := l.makeSpan(startLine, startCol, startOff)
		l.diags.Error("E001", "SYNTAX", "Invalid UTF-8 byte sequence.", span, "Ensure the source file is saved as valid UTF-8.")
		return Token{Type: ILLEGAL, Literal: l.src[startOff:l.offset], Span: span}
	}

	// Newline
	if r == '\n' {
		l.advance()
		return Token{Type: NEWLINE, Literal: "\n", Span: l.makeSpan(startLine, startCol, startOff)}
	}

	// Identifiers & keywords
	if isIdentStart(r) {
		return l.readIdent(startLine, startCol, startOff)
	}

	// Numbers (int or float)
	if r >= '0' && r <= '9' {
		return l.readNumber(startLine, startCol, startOff)
	}

	// String literal
	if r == '"' {
		return l.readString(startLine, startCol, startOff)
	}

	// Operators and punctuation
	l.advance()
	switch r {
	case '(':
		return Token{Type: LPAREN, Literal: "(", Span: l.makeSpan(startLine, startCol, startOff)}
	case ')':
		return Token{Type: RPAREN, Literal: ")", Span: l.makeSpan(startLine, startCol, startOff)}
	case '{':
		return Token{Type: LBRACE, Literal: "{", Span: l.makeSpan(startLine, startCol, startOff)}
	case '}':
		return Token{Type: RBRACE, Literal: "}", Span: l.makeSpan(startLine, startCol, startOff)}
	case '[':
		return Token{Type: LBRACKET, Literal: "[", Span: l.makeSpan(startLine, startCol, startOff)}
	case ']':
		return Token{Type: RBRACKET, Literal: "]", Span: l.makeSpan(startLine, startCol, startOff)}
	case ',':
		return Token{Type: COMMA, Literal: ",", Span: l.makeSpan(startLine, startCol, startOff)}
	case '?':
		return Token{Type: QUESTION, Literal: "?", Span: l.makeSpan(startLine, startCol, startOff)}
	case '%':
		return Token{Type: PERCENT, Literal: "%", Span: l.makeSpan(startLine, startCol, startOff)}
	case ':':
		if next, _ := l.peek(); next == ':' {
			l.advance()
			return Token{Type: COLONCOLON, Literal: "::", Span: l.makeSpan(startLine, startCol, startOff)}
		}
		return Token{Type: COLON, Literal: ":", Span: l.makeSpan(startLine, startCol, startOff)}
	case '.':
		if next, _ := l.peek(); next == '.' {
			l.advance()
			return Token{Type: DOTDOT, Literal: "..", Span: l.makeSpan(startLine, startCol, startOff)}
		}
		return Token{Type: DOT, Literal: ".", Span: l.makeSpan(startLine, startCol, startOff)}
	case '+':
		if next, _ := l.peek(); next == '=' {
			l.advance()
			return Token{Type: PLUS_EQ, Literal: "+=", Span: l.makeSpan(startLine, startCol, startOff)}
		}
		return Token{Type: PLUS, Literal: "+", Span: l.makeSpan(startLine, startCol, startOff)}
	case '-':
		if next, _ := l.peek(); next == '>' {
			l.advance()
			return Token{Type: ARROW, Literal: "->", Span: l.makeSpan(startLine, startCol, startOff)}
		}
		if next, _ := l.peek(); next == '=' {
			l.advance()
			return Token{Type: MINUS_EQ, Literal: "-=", Span: l.makeSpan(startLine, startCol, startOff)}
		}
		return Token{Type: MINUS, Literal: "-", Span: l.makeSpan(startLine, startCol, startOff)}
	case '*':
		if next, _ := l.peek(); next == '=' {
			l.advance()
			return Token{Type: STAR_EQ, Literal: "*=", Span: l.makeSpan(startLine, startCol, startOff)}
		}
		return Token{Type: STAR, Literal: "*", Span: l.makeSpan(startLine, startCol, startOff)}
	case '/':
		if next, _ := l.peek(); next == '=' {
			l.advance()
			return Token{Type: SLASH_EQ, Literal: "/=", Span: l.makeSpan(startLine, startCol, startOff)}
		}
		return Token{Type: SLASH, Literal: "/", Span: l.makeSpan(startLine, startCol, startOff)}
	case '=':
		if next, _ := l.peek(); next == '=' {
			l.advance()
			return Token{Type: EQ, Literal: "==", Span: l.makeSpan(startLine, startCol, startOff)}
		}
		if next, _ := l.peek(); next == '>' {
			l.advance()
			return Token{Type: FAT_ARROW, Literal: "=>", Span: l.makeSpan(startLine, startCol, startOff)}
		}
		return Token{Type: ASSIGN, Literal: "=", Span: l.makeSpan(startLine, startCol, startOff)}
	case '!':
		if next, _ := l.peek(); next == '=' {
			l.advance()
			return Token{Type: NEQ, Literal: "!=", Span: l.makeSpan(startLine, startCol, startOff)}
		}
		return Token{Type: BANG, Literal: "!", Span: l.makeSpan(startLine, startCol, startOff)}
	case '<':
		if next, _ := l.peek(); next == '=' {
			l.advance()
			return Token{Type: LTE, Literal: "<=", Span: l.makeSpan(startLine, startCol, startOff)}
		}
		return Token{Type: LT, Literal: "<", Span: l.makeSpan(startLine, startCol, startOff)}
	case '>':
		if next, _ := l.peek(); next == '=' {
			l.advance()
			return Token{Type: GTE, Literal: ">=", Span: l.makeSpan(startLine, startCol, startOff)}
		}
		return Token{Type: GT, Literal: ">", Span: l.makeSpan(startLine, startCol, startOff)}
	case '&':
		if next, _ := l.peek(); next == '&' {
			l.advance()
			return Token{Type: AND, Literal: "&&", Span: l.makeSpan(startLine, startCol, startOff)}
		}
		span := l.makeSpan(startLine, startCol, startOff)
		l.diags.Error("E005", "SYNTAX", "Unexpected character '&'.", span, "Did you mean logical AND `&&`?")
		return Token{Type: ILLEGAL, Literal: "&", Span: span}
	case '|':
		if next, _ := l.peek(); next == '|' {
			l.advance()
			return Token{Type: OR, Literal: "||", Span: l.makeSpan(startLine, startCol, startOff)}
		}
		span := l.makeSpan(startLine, startCol, startOff)
		l.diags.Error("E005", "SYNTAX", "Unexpected character '|'.", span, "Did you mean logical OR `||`?")
		return Token{Type: ILLEGAL, Literal: "|", Span: span}
	case ';':
		span := l.makeSpan(startLine, startCol, startOff)
		l.diags.Error("E006", "SYNTAX", "Semicolons are not used in Kova.", span, "Remove the `;` — Kova uses newlines to separate statements.")
		return Token{Type: ILLEGAL, Literal: ";", Span: span}
	default:
		span := l.makeSpan(startLine, startCol, startOff)
		l.diags.Error("E005", "SYNTAX", fmt.Sprintf("Unexpected character %q.", r), span, "")
		return Token{Type: ILLEGAL, Literal: string(r), Span: span}
	}
}

func (l *Lexer) readIdent(startLine, startCol, startOff int) Token {
	for l.offset < len(l.src) {
		r, _ := l.peek()
		if !isIdentPart(r) {
			break
		}
		l.advance()
	}
	lit := l.src[startOff:l.offset]
	return Token{
		Type:    LookupIdent(lit),
		Literal: lit,
		Span:    l.makeSpan(startLine, startCol, startOff),
	}
}

func (l *Lexer) readNumber(startLine, startCol, startOff int) Token {
	// Hex (0x...) or Binary (0b...)
	if l.src[l.offset] == '0' && l.offset+1 < len(l.src) {
		next := l.src[l.offset+1]
		if next == 'x' || next == 'X' {
			l.advance()
			l.advance()
			digits := 0
			for l.offset < len(l.src) {
				r, _ := l.peek()
				if isHexDigit(r) {
					digits++
					l.advance()
				} else if r == '_' {
					l.advance()
				} else {
					break
				}
			}
			span := l.makeSpan(startLine, startCol, startOff)
			lit := l.src[startOff:l.offset]
			if digits == 0 {
				l.diags.Error("E007", "SYNTAX", "Invalid hexadecimal integer literal.", span, "Add at least one hex digit after `0x` (e.g. `0xFF`).")
				return Token{Type: ILLEGAL, Literal: lit, Span: span}
			}
			return Token{Type: INT, Literal: lit, Span: span}
		}
		if next == 'b' || next == 'B' {
			l.advance()
			l.advance()
			digits := 0
			for l.offset < len(l.src) {
				r, _ := l.peek()
				if r == '0' || r == '1' {
					digits++
					l.advance()
				} else if r == '_' {
					l.advance()
				} else {
					break
				}
			}
			span := l.makeSpan(startLine, startCol, startOff)
			lit := l.src[startOff:l.offset]
			if digits == 0 {
				l.diags.Error("E007", "SYNTAX", "Invalid binary integer literal.", span, "Add at least one binary digit after `0b` (e.g. `0b1010`).")
				return Token{Type: ILLEGAL, Literal: lit, Span: span}
			}
			return Token{Type: INT, Literal: lit, Span: span}
		}
	}

	isFloat := false
	for l.offset < len(l.src) {
		r, _ := l.peek()
		if (r >= '0' && r <= '9') || r == '_' {
			l.advance()
		} else {
			break
		}
	}

	// Fractional part: must be '.' followed by a digit (so `1..10` stays INT DOTDOT INT)
	if l.offset < len(l.src) && l.src[l.offset] == '.' {
		next := l.peekNextByte()
		if next >= '0' && next <= '9' {
			isFloat = true
			l.advance() // '.'
			for l.offset < len(l.src) {
				r, _ := l.peek()
				if (r >= '0' && r <= '9') || r == '_' {
					l.advance()
				} else {
					break
				}
			}
		}
	}

	// Exponent part: e.g. 1e10, 2.5e-3
	if l.offset < len(l.src) && (l.src[l.offset] == 'e' || l.src[l.offset] == 'E') {
		isFloat = true
		l.advance()
		if l.offset < len(l.src) && (l.src[l.offset] == '+' || l.src[l.offset] == '-') {
			l.advance()
		}
		expDigits := 0
		for l.offset < len(l.src) {
			r, _ := l.peek()
			if r >= '0' && r <= '9' {
				expDigits++
				l.advance()
			} else if r == '_' {
				l.advance()
			} else {
				break
			}
		}
		if expDigits == 0 {
			span := l.makeSpan(startLine, startCol, startOff)
			lit := l.src[startOff:l.offset]
			l.diags.Error("E007", "SYNTAX", "Invalid floating-point exponent.", span, "Add digits after `e` (e.g. `1e10`).")
			return Token{Type: ILLEGAL, Literal: lit, Span: span}
		}
	}

	tokType := INT
	if isFloat {
		tokType = FLOAT
	}
	return Token{
		Type:    tokType,
		Literal: l.src[startOff:l.offset],
		Span:    l.makeSpan(startLine, startCol, startOff),
	}
}

func (l *Lexer) readString(startLine, startCol, startOff int) Token {
	l.advance() // opening '"'
	var b strings.Builder

	for l.offset < len(l.src) {
		r, _ := l.peek()
		if r == '"' {
			l.advance() // closing '"'
			return Token{
				Type:    STRING,
				Literal: b.String(),
				Span:    l.makeSpan(startLine, startCol, startOff),
			}
		}
		if r == '\n' {
			span := l.makeSpan(startLine, startCol, startOff)
			l.diags.Error("E003", "SYNTAX", "Unterminated string literal.", span, "Close the string with `\"` before the end of the line.")
			return Token{Type: ILLEGAL, Literal: b.String(), Span: span}
		}
		if r == '\\' {
			escLine, escCol, escOff := l.line, l.col, l.offset
			l.advance() // '\'
			if l.offset >= len(l.src) {
				break
			}
			esc := l.advance()
			switch esc {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case '\\':
				b.WriteByte('\\')
			case '"':
				b.WriteByte('"')
			case '0':
				b.WriteByte(0)
			default:
				l.diags.Error(
					"E004",
					"SYNTAX",
					fmt.Sprintf("Invalid escape sequence `\\%c`.", esc),
					l.makeSpan(escLine, escCol, escOff),
					"Supported escapes are \\n, \\t, \\r, \\\\, \\\", and \\0.",
				)
			}
			continue
		}
		b.WriteRune(l.advance())
	}

	span := l.makeSpan(startLine, startCol, startOff)
	l.diags.Error("E003", "SYNTAX", "Unterminated string literal at end of file.", span, "Add a closing `\"`.")
	return Token{Type: ILLEGAL, Literal: b.String(), Span: span}
}

func isIdentStart(r rune) bool {
	return r == '_' || unicode.IsLetter(r)
}

func isIdentPart(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

func isHexDigit(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}
