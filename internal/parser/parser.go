package parser

import (
	"fmt"
	"strings"

	"kova/internal/ast"
	"kova/internal/diag"
	"kova/internal/lexer"
)

const maxNestingDepth = 128

// Parser parses a Kova token stream into an AST.
type Parser struct {
	file               string
	tokens             []lexer.Token
	pos                int
	diags              *diag.Bag
	depth              int
	disallowStructLit  bool // true while parsing if/while/for/match header expressions
}

// Parse lexes and parses a Kova source file into an AST.
func Parse(file, src string, diags *diag.Bag) *ast.Program {
	if diags == nil {
		diags = &diag.Bag{}
	}
	l := lexer.New(file, src, diags)
	tokens := l.Tokenize()
	p := New(file, tokens, diags)
	return p.ParseProgram()
}

// New creates a Parser from a pre-tokenized slice.
func New(file string, tokens []lexer.Token, diags *diag.Bag) *Parser {
	if diags == nil {
		diags = &diag.Bag{}
	}
	return &Parser{
		file:   file,
		tokens: tokens,
		diags:  diags,
	}
}

func (p *Parser) cur() lexer.Token {
	if p.pos >= len(p.tokens) {
		if len(p.tokens) == 0 {
			return lexer.Token{Type: lexer.EOF}
		}
		return p.tokens[len(p.tokens)-1]
	}
	return p.tokens[p.pos]
}

func (p *Parser) peek(offset int) lexer.Token {
	idx := p.pos + offset
	if idx < 0 || idx >= len(p.tokens) {
		if len(p.tokens) == 0 {
			return lexer.Token{Type: lexer.EOF}
		}
		return p.tokens[len(p.tokens)-1]
	}
	return p.tokens[idx]
}

func (p *Parser) advance() lexer.Token {
	tok := p.cur()
	if p.pos < len(p.tokens)-1 {
		p.pos++
	}
	return tok
}

func (p *Parser) skipNewlines() {
	for p.cur().Type == lexer.NEWLINE {
		p.advance()
	}
}

func (p *Parser) expect(tt lexer.TokenType, hint string) (lexer.Token, bool) {
	if p.cur().Type == tt {
		return p.advance(), true
	}
	tok := p.cur()
	p.diags.Error(
		"E101",
		"SYNTAX",
		fmt.Sprintf("Expected `%s`, found `%s`.", tt, displayToken(tok)),
		tok.Span,
		hint,
	)
	return tok, false
}

func displayToken(tok lexer.Token) string {
	switch tok.Type {
	case lexer.EOF:
		return "end of file"
	case lexer.NEWLINE:
		return "newline"
	case lexer.STRING:
		return fmt.Sprintf("%q", tok.Literal)
	default:
		if tok.Literal != "" {
			return tok.Literal
		}
		return tok.Type.String()
	}
}

func (p *Parser) enterDepth(span diag.Span) bool {
	p.depth++
	if p.depth > maxNestingDepth {
		p.diags.Error("E109", "SYNTAX", "Maximum nesting depth exceeded.", span, "Simplify deeply nested expressions or blocks.")
		return false
	}
	return true
}

func (p *Parser) leaveDepth() {
	p.depth--
}

// synchronize advances to the next likely top-level or statement boundary after an error.
func (p *Parser) synchronizeTopLevel() {
	for p.cur().Type != lexer.EOF {
		switch p.cur().Type {
		case lexer.FN, lexer.STRUCT, lexer.ENUM, lexer.IMPORT, lexer.PUB:
			return
		}
		p.advance()
	}
}

func (p *Parser) synchronizeStmt() {
	for p.cur().Type != lexer.EOF {
		if p.cur().Type == lexer.NEWLINE {
			p.advance()
			return
		}
		if p.cur().Type == lexer.RBRACE {
			return
		}
		p.advance()
	}
}

// ParseProgram parses the entire file.
func (p *Parser) ParseProgram() *ast.Program {
	prog := &ast.Program{File: p.file}
	startSpan := p.cur().Span

	p.skipNewlines()
	for p.cur().Type != lexer.EOF {
		if p.cur().Type == lexer.IMPORT {
			if imp := p.parseImport(); imp != nil {
				prog.Imports = append(prog.Imports, imp)
			} else {
				p.synchronizeTopLevel()
			}
			p.skipNewlines()
			continue
		}

		decl := p.parseDecl()
		if decl != nil {
			prog.Decls = append(prog.Decls, decl)
		} else {
			p.synchronizeTopLevel()
		}
		p.skipNewlines()
	}

	prog.Span = diag.Merge(startSpan, p.cur().Span)
	return prog
}

func (p *Parser) parseImport() *ast.ImportDecl {
	start := p.advance() // 'import'
	var parts []string

	id, ok := p.expect(lexer.IDENT, "Provide a module or package name after `import`.")
	if !ok {
		return nil
	}
	parts = append(parts, id.Literal)
	endSpan := id.Span

	for p.cur().Type == lexer.DOT {
		p.advance()
		seg, ok := p.expect(lexer.IDENT, "Expected identifier after `.` in import path.")
		if !ok {
			return nil
		}
		parts = append(parts, seg.Literal)
		endSpan = seg.Span
	}

	alias := ""
	if p.cur().Type == lexer.AS {
		p.advance()
		al, ok := p.expect(lexer.IDENT, "Expected alias identifier after `as`.")
		if !ok {
			return nil
		}
		alias = al.Literal
		endSpan = al.Span
	}

	if p.cur().Type != lexer.NEWLINE && p.cur().Type != lexer.EOF {
		p.diags.Error("E102", "SYNTAX", fmt.Sprintf("Unexpected token `%s` after import declaration.", displayToken(p.cur())), p.cur().Span, "Put each import on its own line.")
		p.synchronizeStmt()
	}

	return &ast.ImportDecl{
		Path:  parts,
		Alias: alias,
		Span:  diag.Merge(start.Span, endSpan),
	}
}

func (p *Parser) parseDecl() ast.Decl {
	startSpan := p.cur().Span
	pub := false
	if p.cur().Type == lexer.PUB {
		pub = true
		p.advance()
	}

	switch p.cur().Type {
	case lexer.FN:
		if d := p.parseFnDecl(pub, startSpan); d != nil {
			return d
		}
		return nil
	case lexer.STRUCT:
		if d := p.parseStructDecl(pub, startSpan); d != nil {
			return d
		}
		return nil
	case lexer.ENUM:
		if d := p.parseEnumDecl(pub, startSpan); d != nil {
			return d
		}
		return nil
	default:
		tok := p.cur()
		p.diags.Error(
			"E100",
			"SYNTAX",
			fmt.Sprintf("Unexpected token `%s` at top level.", displayToken(tok)),
			tok.Span,
			"Top-level items must start with `import`, `fn`, `struct`, `enum`, or `pub`.",
		)
		p.advance()
		return nil
	}
}

func (p *Parser) parseFnDecl(pub bool, startSpan diag.Span) *ast.FnDecl {
	p.advance() // 'fn'
	nameTok, ok := p.expect(lexer.IDENT, "Provide a function name after `fn`.")
	if !ok {
		return nil
	}

	if _, ok := p.expect(lexer.LPAREN, "Expected `(` after function name."); !ok {
		return nil
	}

	var params []ast.Param
	p.skipNewlines()
	for p.cur().Type != lexer.RPAREN && p.cur().Type != lexer.EOF {
		paramStart := p.cur().Span
		mutable := false
		if p.cur().Type == lexer.MUT {
			mutable = true
			p.advance()
		}
		pName, ok := p.expect(lexer.IDENT, "Expected parameter name.")
		if !ok {
			return nil
		}
		if _, ok := p.expect(lexer.COLON, "Expected `:` between parameter name and type."); !ok {
			return nil
		}
		pType := p.parseType()
		if pType == nil {
			return nil
		}
		params = append(params, ast.Param{
			Mutable: mutable,
			Name:    pName.Literal,
			Type:    pType,
			Span:    diag.Merge(paramStart, pType.GetSpan()),
		})
		p.skipNewlines()
		if p.cur().Type == lexer.COMMA {
			p.advance()
			p.skipNewlines()
		} else {
			break
		}
	}

	if _, ok := p.expect(lexer.RPAREN, "Expected `)` after parameter list."); !ok {
		return nil
	}

	var retType ast.TypeExpr
	if p.cur().Type == lexer.ARROW {
		p.advance()
		retType = p.parseType()
		if retType == nil {
			return nil
		}
	}

	// Optional `needs` permission clauses (may span multiple lines before `{`)
	var perms []ast.Permission
	p.skipNewlines()
	for p.cur().Type == lexer.NEEDS {
		perm, ok := p.parsePermission()
		if !ok {
			return nil
		}
		perms = append(perms, perm)
		p.skipNewlines()
	}

	body := p.parseBlock()
	if body == nil {
		return nil
	}

	return &ast.FnDecl{
		Pub:         pub,
		Name:        nameTok.Literal,
		Params:      params,
		ReturnType:  retType,
		Permissions: perms,
		Body:        body,
		Span:        diag.Merge(startSpan, body.Span),
	}
}

func (p *Parser) parsePermission() (ast.Permission, bool) {
	start := p.advance() // 'needs'
	first, ok := p.expect(lexer.IDENT, "Expected a permission name after `needs` (e.g. `console`, `net`, `env`, `fs.read`).")
	if !ok {
		return ast.Permission{}, false
	}

	var kindParts []string
	kindParts = append(kindParts, first.Literal)
	endSpan := first.Span

	for p.cur().Type == lexer.DOT {
		p.advance()
		seg, ok := p.expect(lexer.IDENT, "Expected sub-permission name after `.` (e.g. `fs.read`).")
		if !ok {
			return ast.Permission{}, false
		}
		kindParts = append(kindParts, seg.Literal)
		endSpan = seg.Span
	}

	perm := ast.Permission{
		Kind: strings.Join(kindParts, "."),
	}

	if p.cur().Type == lexer.LPAREN {
		p.advance()
		perm.HasScope = true
		if p.cur().Type == lexer.STAR {
			p.advance()
			perm.Wildcard = true
		} else if p.cur().Type == lexer.STRING {
			s := p.advance()
			perm.Scope = s.Literal
		} else {
			p.diags.Error(
				"E103",
				"SYNTAX",
				fmt.Sprintf("Expected string scope or `*` inside permission, found `%s`.", displayToken(p.cur())),
				p.cur().Span,
				`Example: needs net("api.stripe.com") or needs env(*)`,
			)
			return ast.Permission{}, false
		}
		rp, ok := p.expect(lexer.RPAREN, "Expected `)` after permission scope.")
		if !ok {
			return ast.Permission{}, false
		}
		endSpan = rp.Span
	}

	perm.Span = diag.Merge(start.Span, endSpan)
	return perm, true
}

func (p *Parser) parseStructDecl(pub bool, startSpan diag.Span) *ast.StructDecl {
	p.advance() // 'struct'
	nameTok, ok := p.expect(lexer.IDENT, "Expected struct name after `struct`.")
	if !ok {
		return nil
	}
	if _, ok := p.expect(lexer.LBRACE, "Expected `{` to start struct body."); !ok {
		return nil
	}

	var fields []ast.FieldDecl
	p.skipNewlines()
	for p.cur().Type != lexer.RBRACE && p.cur().Type != lexer.EOF {
		fStart := p.cur().Span
		fPub := false
		if p.cur().Type == lexer.PUB {
			fPub = true
			p.advance()
		}
		fName, ok := p.expect(lexer.IDENT, "Expected field name in struct.")
		if !ok {
			return nil
		}
		if _, ok := p.expect(lexer.COLON, "Expected `:` after field name."); !ok {
			return nil
		}
		fType := p.parseType()
		if fType == nil {
			return nil
		}
		fields = append(fields, ast.FieldDecl{
			Pub:  fPub,
			Name: fName.Literal,
			Type: fType,
			Span: diag.Merge(fStart, fType.GetSpan()),
		})
		if p.cur().Type == lexer.COMMA {
			p.advance()
		}
		p.skipNewlines()
	}

	rb, ok := p.expect(lexer.RBRACE, "Expected `}` to close struct body.")
	if !ok {
		return nil
	}

	return &ast.StructDecl{
		Pub:    pub,
		Name:   nameTok.Literal,
		Fields: fields,
		Span:   diag.Merge(startSpan, rb.Span),
	}
}

func (p *Parser) parseEnumDecl(pub bool, startSpan diag.Span) *ast.EnumDecl {
	p.advance() // 'enum'
	nameTok, ok := p.expect(lexer.IDENT, "Expected enum name after `enum`.")
	if !ok {
		return nil
	}
	if _, ok := p.expect(lexer.LBRACE, "Expected `{` to start enum body."); !ok {
		return nil
	}

	var variants []ast.EnumVariant
	p.skipNewlines()
	for p.cur().Type != lexer.RBRACE && p.cur().Type != lexer.EOF {
		vName, ok := p.expect(lexer.IDENT, "Expected variant name in enum.")
		if !ok {
			return nil
		}
		endSpan := vName.Span
		var payload []ast.TypeExpr
		if p.cur().Type == lexer.LPAREN {
			p.advance()
			p.skipNewlines()
			for p.cur().Type != lexer.RPAREN && p.cur().Type != lexer.EOF {
				t := p.parseType()
				if t == nil {
					return nil
				}
				payload = append(payload, t)
				p.skipNewlines()
				if p.cur().Type == lexer.COMMA {
					p.advance()
					p.skipNewlines()
				} else {
					break
				}
			}
			rp, ok := p.expect(lexer.RPAREN, "Expected `)` after enum variant payload types.")
			if !ok {
				return nil
			}
			endSpan = rp.Span
		}
		variants = append(variants, ast.EnumVariant{
			Name:   vName.Literal,
			Fields: payload,
			Span:   diag.Merge(vName.Span, endSpan),
		})
		if p.cur().Type == lexer.COMMA {
			p.advance()
		}
		p.skipNewlines()
	}

	rb, ok := p.expect(lexer.RBRACE, "Expected `}` to close enum body.")
	if !ok {
		return nil
	}

	return &ast.EnumDecl{
		Pub:      pub,
		Name:     nameTok.Literal,
		Variants: variants,
		Span:     diag.Merge(startSpan, rb.Span),
	}
}

func (p *Parser) parseType() ast.TypeExpr {
	if !p.enterDepth(p.cur().Span) {
		return nil
	}
	defer p.leaveDepth()

	nameTok, ok := p.expect(lexer.IDENT, "Expected a type name (e.g. `Int`, `String`, `Result<T, E>`).")
	if !ok {
		return nil
	}
	endSpan := nameTok.Span
	var args []ast.TypeExpr

	if p.cur().Type == lexer.LT {
		p.advance()
		p.skipNewlines()
		for p.cur().Type != lexer.GT && p.cur().Type != lexer.EOF {
			arg := p.parseType()
			if arg == nil {
				return nil
			}
			args = append(args, arg)
			p.skipNewlines()
			if p.cur().Type == lexer.COMMA {
				p.advance()
				p.skipNewlines()
			} else {
				break
			}
		}
		gt, ok := p.expect(lexer.GT, "Expected `>` to close generic type arguments.")
		if !ok {
			return nil
		}
		endSpan = gt.Span
	}

	return &ast.NamedType{
		Name: nameTok.Literal,
		Args: args,
		Span: diag.Merge(nameTok.Span, endSpan),
	}
}

func (p *Parser) parseBlock() *ast.BlockStmt {
	lb, ok := p.expect(lexer.LBRACE, "Expected `{` to start block.")
	if !ok {
		return nil
	}
	if !p.enterDepth(lb.Span) {
		return nil
	}
	defer p.leaveDepth()

	var stmts []ast.Stmt
	p.skipNewlines()
	for p.cur().Type != lexer.RBRACE && p.cur().Type != lexer.EOF {
		stmt := p.parseStmt()
		if stmt != nil {
			stmts = append(stmts, stmt)
		} else {
			p.synchronizeStmt()
		}
		p.skipNewlines()
	}

	rb, ok := p.expect(lexer.RBRACE, "Expected `}` to close block.")
	if !ok {
		return nil
	}

	return &ast.BlockStmt{
		Stmts: stmts,
		Span:  diag.Merge(lb.Span, rb.Span),
	}
}

func (p *Parser) parseStmt() ast.Stmt {
	switch p.cur().Type {
	case lexer.LET:
		if s := p.parseLetStmt(); s != nil {
			return s
		}
		return nil
	case lexer.RETURN:
		if s := p.parseReturnStmt(); s != nil {
			return s
		}
		return nil
	case lexer.BREAK:
		tok := p.advance()
		p.expectStmtEnd()
		return &ast.BreakStmt{Span: tok.Span}
	case lexer.CONTINUE:
		tok := p.advance()
		p.expectStmtEnd()
		return &ast.ContinueStmt{Span: tok.Span}
	case lexer.IF:
		if s := p.parseIfStmt(); s != nil {
			return s
		}
		return nil
	case lexer.WHILE:
		if s := p.parseWhileStmt(); s != nil {
			return s
		}
		return nil
	case lexer.FOR:
		if s := p.parseForStmt(); s != nil {
			return s
		}
		return nil
	default:
		return p.parseExprOrAssignStmt()
	}
}

func (p *Parser) expectStmtEnd() {
	if p.cur().Type == lexer.NEWLINE || p.cur().Type == lexer.RBRACE || p.cur().Type == lexer.EOF {
		if p.cur().Type == lexer.NEWLINE {
			p.advance()
		}
		return
	}
	p.diags.Error(
		"E104",
		"SYNTAX",
		fmt.Sprintf("Unexpected token `%s` at end of statement.", displayToken(p.cur())),
		p.cur().Span,
		"Put each statement on a new line.",
	)
	p.synchronizeStmt()
}

func (p *Parser) parseLetStmt() *ast.LetStmt {
	start := p.advance() // 'let'
	mutable := false
	if p.cur().Type == lexer.MUT {
		mutable = true
		p.advance()
	}

	nameTok, ok := p.expect(lexer.IDENT, "Expected variable name after `let`.")
	if !ok {
		return nil
	}

	var typ ast.TypeExpr
	if p.cur().Type == lexer.COLON {
		p.advance()
		typ = p.parseType()
		if typ == nil {
			return nil
		}
	}

	if _, ok := p.expect(lexer.ASSIGN, "Expected `=` and an initial value in `let` binding."); !ok {
		return nil
	}

	p.skipNewlines()
	val := p.parseExpr(0)
	if val == nil {
		return nil
	}
	p.expectStmtEnd()

	return &ast.LetStmt{
		Mutable: mutable,
		Name:    nameTok.Literal,
		Type:    typ,
		Value:   val,
		Span:    diag.Merge(start.Span, val.GetSpan()),
	}
}

func (p *Parser) parseReturnStmt() *ast.ReturnStmt {
	start := p.advance() // 'return'
	if p.cur().Type == lexer.NEWLINE || p.cur().Type == lexer.RBRACE || p.cur().Type == lexer.EOF {
		if p.cur().Type == lexer.NEWLINE {
			p.advance()
		}
		return &ast.ReturnStmt{Span: start.Span}
	}
	val := p.parseExpr(0)
	if val == nil {
		return nil
	}
	p.expectStmtEnd()
	return &ast.ReturnStmt{
		Value: val,
		Span:  diag.Merge(start.Span, val.GetSpan()),
	}
}

func (p *Parser) parseHeaderExpr() ast.Expr {
	prev := p.disallowStructLit
	p.disallowStructLit = true
	expr := p.parseExpr(0)
	p.disallowStructLit = prev
	return expr
}

func (p *Parser) parseIfStmt() *ast.IfStmt {
	start := p.advance() // 'if'
	cond := p.parseHeaderExpr()
	if cond == nil {
		return nil
	}
	thenBlock := p.parseBlock()
	if thenBlock == nil {
		return nil
	}

	var elseStmt ast.Stmt
	endSpan := thenBlock.Span

	if p.cur().Type == lexer.ELSE {
		p.advance()
		if p.cur().Type == lexer.IF {
			elseIf := p.parseIfStmt()
			if elseIf == nil {
				return nil
			}
			elseStmt = elseIf
			endSpan = elseIf.Span
		} else {
			elseBlock := p.parseBlock()
			if elseBlock == nil {
				return nil
			}
			elseStmt = elseBlock
			endSpan = elseBlock.Span
		}
	}

	return &ast.IfStmt{
		Cond: cond,
		Then: thenBlock,
		Else: elseStmt,
		Span: diag.Merge(start.Span, endSpan),
	}
}

func (p *Parser) parseWhileStmt() *ast.WhileStmt {
	start := p.advance() // 'while'
	cond := p.parseHeaderExpr()
	if cond == nil {
		return nil
	}
	body := p.parseBlock()
	if body == nil {
		return nil
	}
	return &ast.WhileStmt{
		Cond: cond,
		Body: body,
		Span: diag.Merge(start.Span, body.Span),
	}
}

func (p *Parser) parseForStmt() *ast.ForStmt {
	start := p.advance() // 'for'
	varTok, ok := p.expect(lexer.IDENT, "Expected loop variable name after `for`.")
	if !ok {
		return nil
	}
	if _, ok := p.expect(lexer.IN, "Expected `in` after loop variable."); !ok {
		return nil
	}
	iter := p.parseHeaderExpr()
	if iter == nil {
		return nil
	}
	body := p.parseBlock()
	if body == nil {
		return nil
	}
	return &ast.ForStmt{
		Var:  varTok.Literal,
		Iter: iter,
		Body: body,
		Span: diag.Merge(start.Span, body.Span),
	}
}

func isAssignOp(tt lexer.TokenType) bool {
	switch tt {
	case lexer.ASSIGN, lexer.PLUS_EQ, lexer.MINUS_EQ, lexer.STAR_EQ, lexer.SLASH_EQ:
		return true
	default:
		return false
	}
}

func (p *Parser) parseExprOrAssignStmt() ast.Stmt {
	expr := p.parseExpr(0)
	if expr == nil {
		return nil
	}

	if isAssignOp(p.cur().Type) {
		opTok := p.advance()
		p.skipNewlines()
		val := p.parseExpr(0)
		if val == nil {
			return nil
		}
		p.expectStmtEnd()
		return &ast.AssignStmt{
			Target: expr,
			Op:     opTok.Type,
			Value:  val,
			Span:   diag.Merge(expr.GetSpan(), val.GetSpan()),
		}
	}

	p.expectStmtEnd()
	return &ast.ExprStmt{
		Expr: expr,
		Span: expr.GetSpan(),
	}
}

// --- Pratt Expression Parser ---

func infixPrecedence(tt lexer.TokenType) int {
	switch tt {
	case lexer.OR:
		return 10
	case lexer.AND:
		return 20
	case lexer.EQ, lexer.NEQ:
		return 30
	case lexer.LT, lexer.LTE, lexer.GT, lexer.GTE:
		return 40
	case lexer.DOTDOT:
		return 50
	case lexer.PLUS, lexer.MINUS:
		return 60
	case lexer.STAR, lexer.SLASH, lexer.PERCENT:
		return 70
	default:
		return 0
	}
}

func (p *Parser) parseExpr(minPrec int) ast.Expr {
	if !p.enterDepth(p.cur().Span) {
		return nil
	}
	defer p.leaveDepth()

	left := p.parsePrefix()
	if left == nil {
		return nil
	}

	// Postfix loop: calls, field access, indexing, try `?`
	left = p.parsePostfix(left)
	if left == nil {
		return nil
	}

	for {
		prec := infixPrecedence(p.cur().Type)
		if prec == 0 || prec <= minPrec {
			break
		}
		opTok := p.advance()
		p.skipNewlines() // allow multiline expressions after binary operator
		right := p.parseExpr(prec)
		if right == nil {
			return nil
		}
		left = &ast.BinaryExpr{
			Left:  left,
			Op:    opTok.Type,
			Right: right,
			Span:  diag.Merge(left.GetSpan(), right.GetSpan()),
		}
	}

	return left
}

func (p *Parser) parsePrefix() ast.Expr {
	tok := p.cur()
	switch tok.Type {
	case lexer.INT:
		p.advance()
		return &ast.IntLit{Raw: tok.Literal, Span: tok.Span}
	case lexer.FLOAT:
		p.advance()
		return &ast.FloatLit{Raw: tok.Literal, Span: tok.Span}
	case lexer.STRING:
		p.advance()
		return &ast.StringLit{Value: tok.Literal, Span: tok.Span}
	case lexer.TRUE:
		p.advance()
		return &ast.BoolLit{Value: true, Span: tok.Span}
	case lexer.FALSE:
		p.advance()
		return &ast.BoolLit{Value: false, Span: tok.Span}
	case lexer.IDENT:
		p.advance()
		// Enum::Variant path
		if p.cur().Type == lexer.COLONCOLON {
			p.advance()
			variant, ok := p.expect(lexer.IDENT, "Expected variant name after `::`.")
			if !ok {
				return nil
			}
			return &ast.FieldExpr{
				Object: &ast.Ident{Name: tok.Literal, Span: tok.Span},
				Field:  variant.Literal,
				Span:   diag.Merge(tok.Span, variant.Span),
			}
		}
		// Struct literal: Name { field: value, ... }
		if !p.disallowStructLit && p.cur().Type == lexer.LBRACE {
			if sl := p.parseStructLit(tok); sl != nil {
				return sl
			}
			return nil
		}
		return &ast.Ident{Name: tok.Literal, Span: tok.Span}
	case lexer.MINUS, lexer.BANG:
		p.advance()
		operand := p.parseExpr(80)
		if operand == nil {
			return nil
		}
		return &ast.UnaryExpr{
			Op:      tok.Type,
			Operand: operand,
			Span:    diag.Merge(tok.Span, operand.GetSpan()),
		}
	case lexer.LPAREN:
		p.advance()
		p.skipNewlines()
		prev := p.disallowStructLit
		p.disallowStructLit = false
		inner := p.parseExpr(0)
		p.disallowStructLit = prev
		if inner == nil {
			return nil
		}
		p.skipNewlines()
		if _, ok := p.expect(lexer.RPAREN, "Expected `)` to close parenthesized expression."); !ok {
			return nil
		}
		return inner
	case lexer.LBRACKET:
		if ll := p.parseListLit(); ll != nil {
			return ll
		}
		return nil
	case lexer.MATCH:
		if m := p.parseMatchExpr(); m != nil {
			return m
		}
		return nil
	default:
		p.diags.Error(
			"E105",
			"SYNTAX",
			fmt.Sprintf("Unexpected token `%s` in expression.", displayToken(tok)),
			tok.Span,
			"Expected a literal, identifier, `(`, `[`, or `match`.",
		)
		return nil
	}
}

func (p *Parser) parsePostfix(left ast.Expr) ast.Expr {
	for {
		switch p.cur().Type {
		case lexer.LPAREN:
			p.advance()
			var args []ast.Expr
			p.skipNewlines()
			prev := p.disallowStructLit
			p.disallowStructLit = false
			for p.cur().Type != lexer.RPAREN && p.cur().Type != lexer.EOF {
				arg := p.parseExpr(0)
				if arg == nil {
					p.disallowStructLit = prev
					return nil
				}
				args = append(args, arg)
				p.skipNewlines()
				if p.cur().Type == lexer.COMMA {
					p.advance()
					p.skipNewlines()
				} else {
					break
				}
			}
			p.disallowStructLit = prev
			rp, ok := p.expect(lexer.RPAREN, "Expected `)` after call arguments.")
			if !ok {
				return nil
			}
			left = &ast.CallExpr{
				Callee: left,
				Args:   args,
				Span:   diag.Merge(left.GetSpan(), rp.Span),
			}
		case lexer.DOT:
			p.advance()
			field, ok := p.expect(lexer.IDENT, "Expected field or method name after `.`.")
			if !ok {
				return nil
			}
			left = &ast.FieldExpr{
				Object: left,
				Field:  field.Literal,
				Span:   diag.Merge(left.GetSpan(), field.Span),
			}
		case lexer.LBRACKET:
			p.advance()
			p.skipNewlines()
			prev := p.disallowStructLit
			p.disallowStructLit = false
			idx := p.parseExpr(0)
			p.disallowStructLit = prev
			if idx == nil {
				return nil
			}
			p.skipNewlines()
			rb, ok := p.expect(lexer.RBRACKET, "Expected `]` after index expression.")
			if !ok {
				return nil
			}
			left = &ast.IndexExpr{
				Object: left,
				Index:  idx,
				Span:   diag.Merge(left.GetSpan(), rb.Span),
			}
		case lexer.QUESTION:
			q := p.advance()
			left = &ast.TryExpr{
				Expr: left,
				Span: diag.Merge(left.GetSpan(), q.Span),
			}
		default:
			return left
		}
	}
}

func (p *Parser) parseListLit() *ast.ListLit {
	lb := p.advance() // '['
	var elems []ast.Expr
	p.skipNewlines()
	prev := p.disallowStructLit
	p.disallowStructLit = false
	for p.cur().Type != lexer.RBRACKET && p.cur().Type != lexer.EOF {
		elem := p.parseExpr(0)
		if elem == nil {
			p.disallowStructLit = prev
			return nil
		}
		elems = append(elems, elem)
		p.skipNewlines()
		if p.cur().Type == lexer.COMMA {
			p.advance()
			p.skipNewlines()
		} else {
			break
		}
	}
	p.disallowStructLit = prev
	rb, ok := p.expect(lexer.RBRACKET, "Expected `]` to close list literal.")
	if !ok {
		return nil
	}
	return &ast.ListLit{
		Elements: elems,
		Span:     diag.Merge(lb.Span, rb.Span),
	}
}

func (p *Parser) parseStructLit(nameTok lexer.Token) *ast.StructLit {
	p.advance() // '{'
	var fields []ast.StructFieldInit
	p.skipNewlines()
	for p.cur().Type != lexer.RBRACE && p.cur().Type != lexer.EOF {
		fName, ok := p.expect(lexer.IDENT, "Expected field name in struct literal.")
		if !ok {
			return nil
		}
		if _, ok := p.expect(lexer.COLON, "Expected `:` after struct field name."); !ok {
			return nil
		}
		p.skipNewlines()
		val := p.parseExpr(0)
		if val == nil {
			return nil
		}
		fields = append(fields, ast.StructFieldInit{
			Name:  fName.Literal,
			Value: val,
			Span:  diag.Merge(fName.Span, val.GetSpan()),
		})
		p.skipNewlines()
		if p.cur().Type == lexer.COMMA {
			p.advance()
			p.skipNewlines()
		} else {
			break
		}
	}
	rb, ok := p.expect(lexer.RBRACE, "Expected `}` to close struct literal.")
	if !ok {
		return nil
	}
	return &ast.StructLit{
		TypeName: nameTok.Literal,
		Fields:   fields,
		Span:     diag.Merge(nameTok.Span, rb.Span),
	}
}

func (p *Parser) parseMatchExpr() *ast.MatchExpr {
	start := p.advance() // 'match'
	subject := p.parseHeaderExpr()
	if subject == nil {
		return nil
	}
	if _, ok := p.expect(lexer.LBRACE, "Expected `{` to start match arms."); !ok {
		return nil
	}

	var arms []ast.MatchArm
	p.skipNewlines()
	for p.cur().Type != lexer.RBRACE && p.cur().Type != lexer.EOF {
		pat, ok := p.parsePattern()
		if !ok {
			return nil
		}
		if _, ok := p.expect(lexer.FAT_ARROW, "Expected `=>` after match pattern."); !ok {
			return nil
		}
		p.skipNewlines()
		arm := ast.MatchArm{Pattern: pat}
		if p.cur().Type == lexer.LBRACE {
			blk := p.parseBlock()
			if blk == nil {
				return nil
			}
			arm.Block = blk
			arm.Span = diag.Merge(pat.Span, blk.Span)
		} else {
			body := p.parseExpr(0)
			if body == nil {
				return nil
			}
			arm.Body = body
			arm.Span = diag.Merge(pat.Span, body.GetSpan())
		}
		arms = append(arms, arm)
		if p.cur().Type == lexer.COMMA {
			p.advance()
		}
		p.skipNewlines()
	}

	rb, ok := p.expect(lexer.RBRACE, "Expected `}` to close match expression.")
	if !ok {
		return nil
	}
	return &ast.MatchExpr{
		Subject: subject,
		Arms:    arms,
		Span:    diag.Merge(start.Span, rb.Span),
	}
}

func (p *Parser) parsePattern() (ast.Pattern, bool) {
	tok := p.cur()
	switch tok.Type {
	case lexer.INT:
		p.advance()
		return ast.Pattern{Kind: "int", Literal: tok.Literal, Span: tok.Span}, true
	case lexer.STRING:
		p.advance()
		return ast.Pattern{Kind: "string", Literal: tok.Literal, Span: tok.Span}, true
	case lexer.TRUE, lexer.FALSE:
		p.advance()
		return ast.Pattern{Kind: "bool", Literal: tok.Literal, Span: tok.Span}, true
	case lexer.IDENT:
		p.advance()
		if tok.Literal == "_" {
			return ast.Pattern{Kind: "wildcard", Name: "_", Span: tok.Span}, true
		}
		typeName := ""
		name := tok.Literal
		endSpan := tok.Span
		isVariant := false
		if p.cur().Type == lexer.COLONCOLON {
			p.advance()
			vTok, ok := p.expect(lexer.IDENT, "Expected variant name after `::` in pattern.")
			if !ok {
				return ast.Pattern{}, false
			}
			typeName = name
			name = vTok.Literal
			endSpan = vTok.Span
			isVariant = true
		}
		var bindings []string
		if p.cur().Type == lexer.LPAREN {
			isVariant = true
			p.advance()
			for p.cur().Type != lexer.RPAREN && p.cur().Type != lexer.EOF {
				bTok, ok := p.expect(lexer.IDENT, "Expected binding name in pattern.")
				if !ok {
					return ast.Pattern{}, false
				}
				bindings = append(bindings, bTok.Literal)
				if p.cur().Type == lexer.COMMA {
					p.advance()
				} else {
					break
				}
			}
			rp, ok := p.expect(lexer.RPAREN, "Expected `)` after pattern bindings.")
			if !ok {
				return ast.Pattern{}, false
			}
			endSpan = rp.Span
		}
		kind := "ident"
		if isVariant || name == "None" {
			kind = "variant"
		}
		return ast.Pattern{
			Kind:     kind,
			TypeName: typeName,
			Name:     name,
			Bindings: bindings,
			Span:     diag.Merge(tok.Span, endSpan),
		}, true
	default:
		p.diags.Error(
			"E106",
			"SYNTAX",
			fmt.Sprintf("Invalid match pattern starting with `%s`.", displayToken(tok)),
			tok.Span,
			"Use a literal, variant (e.g. `Some(x)` or `None`), or `_` wildcard.",
		)
		return ast.Pattern{}, false
	}
}
