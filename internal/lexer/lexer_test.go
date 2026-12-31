package lexer

import (
	"testing"

	"kova/internal/diag"
)

func TestLexerAllTokens(t *testing.T) {
	src := `import std.net as http
pub fn charge(mut amount: Float) -> Result<String, Error>
    needs net("api.stripe.com")
    needs env(*)
{
    let x = 1_000 + 0xFF - 0b1010 * 3.14 / 1.5e-2 % 2
    let r = 1..10
    if x >= 0 && x <= 100 || !false == true != false {
        x += 1
        x -= 1
        x *= 2
        x /= 2
        return Status::Ok(arr[0]?)
    } else {
        match x {
            0 => break
            _ => continue
        }
    }
}
struct S {}
enum E {}
while true { for i in r {} }
`
	var diags diag.Bag
	l := New("test.kova", src, &diags)
	tokens := l.Tokenize()

	if diags.HasErrors() {
		for _, d := range diags.All() {
			t.Errorf("unexpected diag: %s", d.Format(src))
		}
	}

	// Verify key token sequence presence and no ILLEGAL tokens
	found := map[TokenType]int{}
	for _, tok := range tokens {
		if tok.Type == ILLEGAL {
			t.Errorf("unexpected ILLEGAL token %q at %+v", tok.Literal, tok.Span)
		}
		found[tok.Type]++
	}

	mustHave := []TokenType{
		IMPORT, AS, PUB, FN, MUT, ARROW, NEEDS, LET, IF, ELSE, RETURN,
		MATCH, BREAK, CONTINUE, STRUCT, ENUM, WHILE, FOR, IN, TRUE, FALSE,
		PLUS, MINUS, STAR, SLASH, PERCENT, DOTDOT, GTE, LTE, AND, OR, BANG,
		EQ, NEQ, PLUS_EQ, MINUS_EQ, STAR_EQ, SLASH_EQ, COLONCOLON, QUESTION,
		FAT_ARROW, LPAREN, RPAREN, LBRACE, RBRACE, LBRACKET, RBRACKET, COMMA,
		COLON, DOT, INT, FLOAT, STRING, IDENT, NEWLINE, EOF,
	}
	for _, tt := range mustHave {
		if found[tt] == 0 {
			t.Errorf("expected token %v to be present", tt)
		}
	}
}

func TestLexerRangeVsFloat(t *testing.T) {
	src := "1..10 3.14 0.5"
	var diags diag.Bag
	tokens := New("range.kova", src, &diags).Tokenize()
	if diags.HasErrors() {
		t.Fatalf("unexpected errors: %v", diags.All())
	}

	want := []struct {
		typ TokenType
		lit string
	}{
		{INT, "1"},
		{DOTDOT, ".."},
		{INT, "10"},
		{FLOAT, "3.14"},
		{FLOAT, "0.5"},
		{EOF, ""},
	}
	if len(tokens) != len(want) {
		t.Fatalf("got %d tokens, want %d", len(tokens), len(want))
	}
	for i, w := range want {
		if tokens[i].Type != w.typ || tokens[i].Literal != w.lit {
			t.Errorf("token[%d] = (%v, %q), want (%v, %q)", i, tokens[i].Type, tokens[i].Literal, w.typ, w.lit)
		}
	}
}

func TestLexerStringsAndEscapes(t *testing.T) {
	src := `"hello\nworld\t\"\\\/\0"`
	// Note: \/ is invalid escape, should produce E004
	var diags diag.Bag
	tokens := New("str.kova", src, &diags).Tokenize()
	if !diags.HasErrors() {
		t.Fatalf("expected invalid escape error for \\/")
	}
	if tokens[0].Type != STRING {
		t.Fatalf("expected STRING token, got %v", tokens[0].Type)
	}

	// Valid escapes
	var diags2 diag.Bag
	src2 := `"a\nb\tc\rd\\e\"f\0g"`
	tokens2 := New("str2.kova", src2, &diags2).Tokenize()
	if diags2.HasErrors() {
		t.Fatalf("unexpected errors: %v", diags2.All())
	}
	want := "a\nb\tc\rd\\e\"f\x00g"
	if tokens2[0].Literal != want {
		t.Errorf("got %q, want %q", tokens2[0].Literal, want)
	}
}

func TestLexerNestedCommentsAndErrors(t *testing.T) {
	// Nested block comment should succeed
	src := "let /* outer /* inner */ still outer */ x = 1"
	var diags diag.Bag
	tokens := New("c.kova", src, &diags).Tokenize()
	if diags.HasErrors() {
		t.Fatalf("unexpected errors in nested comment: %v", diags.All())
	}
	if len(tokens) != 5 || tokens[0].Type != LET || tokens[1].Literal != "x" || tokens[3].Literal != "1" {
		t.Fatalf("unexpected tokens after nested comment: %+v", tokens)
	}

	// Unterminated block comment
	var diags2 diag.Bag
	New("badc.kova", "let /* outer /* inner */ x", &diags2).Tokenize()
	if !diags2.HasErrors() || diags2.All()[0].Code != "E002" {
		t.Fatalf("expected E002 for unterminated nested block comment, got %+v", diags2.All())
	}
}

func TestLexerErrorCases(t *testing.T) {
	cases := []struct {
		name string
		src  string
		code string
	}{
		{"unterminated string newline", "\"hello\nworld\"", "E003"},
		{"unterminated string eof", "\"hello", "E003"},
		{"semicolon rejected", "let x = 1;", "E006"},
		{"single ampersand", "a & b", "E005"},
		{"single pipe", "a | b", "E005"},
		{"bad hex", "0x", "E007"},
		{"bad binary", "0b", "E007"},
		{"bad exponent", "1e+", "E007"},
		{"invalid utf8", string([]byte{0xff, 0xfe}), "E001"},
		{"unknown symbol", "@foo", "E005"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var diags diag.Bag
			tokens := New("err.kova", tc.src, &diags).Tokenize()
			if !diags.HasErrors() {
				t.Fatalf("expected error %s for %q, got none (tokens=%+v)", tc.code, tc.src, tokens)
			}
			if diags.All()[0].Code != tc.code {
				t.Errorf("got error code %s, want %s (%s)", diags.All()[0].Code, tc.code, diags.All()[0].Message)
			}
		})
	}
}

func FuzzLexer(f *testing.F) {
	f.Add(`fn main() needs console { console.println("hi") }`)
	f.Add(`/* nested /* comment */ */ 1..10 0xFF 0b1010 3.14e-2`)
	f.Add(`"unterminated\n`)
	f.Add(string([]byte{0xff, 0x00, 0xfe, '"', '\\'}))

	f.Fuzz(func(t *testing.T, input string) {
		var diags diag.Bag
		tokens := New("fuzz.kova", input, &diags).Tokenize()
		if len(tokens) == 0 || tokens[len(tokens)-1].Type != EOF {
			t.Fatalf("lexer must always terminate with EOF token")
		}
	})
}
