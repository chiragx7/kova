package lexer

import "kova/internal/diag"

// TokenType identifies the lexical category of a token.
type TokenType int

const (
	ILLEGAL TokenType = iota
	EOF
	NEWLINE

	// Literals & Identifiers
	IDENT
	INT
	FLOAT
	STRING

	// Keywords
	FN
	LET
	MUT
	RETURN
	IF
	ELSE
	WHILE
	FOR
	IN
	MATCH
	STRUCT
	ENUM
	IMPORT
	AS
	PUB
	NEEDS
	TRUE
	FALSE
	BREAK
	CONTINUE

	// Operators
	PLUS       // +
	MINUS      // -
	STAR       // *
	SLASH      // /
	PERCENT    // %
	EQ         // ==
	NEQ        // !=
	LT         // <
	LTE        // <=
	GT         // >
	GTE        // >=
	AND        // &&
	OR         // ||
	BANG       // !
	ASSIGN     // =
	PLUS_EQ    // +=
	MINUS_EQ   // -=
	STAR_EQ    // *=
	SLASH_EQ   // /=
	ARROW      // ->
	FAT_ARROW  // =>
	QUESTION   // ?
	DOT        // .
	DOTDOT     // ..
	COLONCOLON // ::

	// Delimiters
	LPAREN   // (
	RPAREN   // )
	LBRACE   // {
	RBRACE   // }
	LBRACKET // [
	RBRACKET // ]
	COMMA    // ,
	COLON    // :
)

var tokenNames = map[TokenType]string{
	ILLEGAL:    "ILLEGAL",
	EOF:        "EOF",
	NEWLINE:    "NEWLINE",
	IDENT:      "IDENT",
	INT:        "INT",
	FLOAT:      "FLOAT",
	STRING:     "STRING",
	FN:         "fn",
	LET:        "let",
	MUT:        "mut",
	RETURN:     "return",
	IF:         "if",
	ELSE:       "else",
	WHILE:      "while",
	FOR:        "for",
	IN:         "in",
	MATCH:      "match",
	STRUCT:     "struct",
	ENUM:       "enum",
	IMPORT:     "import",
	AS:         "as",
	PUB:        "pub",
	NEEDS:      "needs",
	TRUE:       "true",
	FALSE:      "false",
	BREAK:      "break",
	CONTINUE:   "continue",
	PLUS:       "+",
	MINUS:      "-",
	STAR:       "*",
	SLASH:      "/",
	PERCENT:    "%",
	EQ:         "==",
	NEQ:        "!=",
	LT:         "<",
	LTE:        "<=",
	GT:         ">",
	GTE:        ">=",
	AND:        "&&",
	OR:         "||",
	BANG:       "!",
	ASSIGN:     "=",
	PLUS_EQ:    "+=",
	MINUS_EQ:   "-=",
	STAR_EQ:    "*=",
	SLASH_EQ:   "/=",
	ARROW:      "->",
	FAT_ARROW:  "=>",
	QUESTION:   "?",
	DOT:        ".",
	DOTDOT:     "..",
	COLONCOLON: "::",
	LPAREN:     "(",
	RPAREN:     ")",
	LBRACE:     "{",
	RBRACE:     "}",
	LBRACKET:   "[",
	RBRACKET:   "]",
	COMMA:      ",",
	COLON:      ":",
}

func (t TokenType) String() string {
	if s, ok := tokenNames[t]; ok {
		return s
	}
	return "UNKNOWN"
}

var keywords = map[string]TokenType{
	"fn":       FN,
	"let":      LET,
	"mut":      MUT,
	"return":   RETURN,
	"if":       IF,
	"else":     ELSE,
	"while":    WHILE,
	"for":      FOR,
	"in":       IN,
	"match":    MATCH,
	"struct":   STRUCT,
	"enum":     ENUM,
	"import":   IMPORT,
	"as":       AS,
	"pub":      PUB,
	"needs":    NEEDS,
	"true":     TRUE,
	"false":    FALSE,
	"break":    BREAK,
	"continue": CONTINUE,
}

// LookupIdent returns the keyword TokenType if ident is a keyword, else IDENT.
func LookupIdent(ident string) TokenType {
	if tok, ok := keywords[ident]; ok {
		return tok
	}
	return IDENT
}

// Token represents a single lexical token with its source span.
type Token struct {
	Type    TokenType
	Literal string
	Span    diag.Span
}
