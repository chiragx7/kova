package ast

import (
	"kova/internal/diag"
	"kova/internal/lexer"
)

// Node is implemented by all AST nodes.
type Node interface {
	GetSpan() diag.Span
}

// Decl is implemented by all top-level declarations.
type Decl interface {
	Node
	declNode()
}

// Stmt is implemented by all statements.
type Stmt interface {
	Node
	stmtNode()
}

// Expr is implemented by all expressions.
type Expr interface {
	Node
	exprNode()
}

// TypeExpr is implemented by type annotations.
type TypeExpr interface {
	Node
	typeNode()
}

// Program is the root AST node for a single .kova source file.
type Program struct {
	File    string
	Imports []*ImportDecl
	Decls   []Decl
	Span    diag.Span
}

func (p *Program) GetSpan() diag.Span { return p.Span }

// ImportDecl represents `import fast_json` or `import std.net as http`.
type ImportDecl struct {
	Path  []string
	Alias string
	Span  diag.Span
}

func (d *ImportDecl) GetSpan() diag.Span { return d.Span }

// Permission represents a `needs` clause such as `needs net("api.stripe.com")` or `needs console`.
type Permission struct {
	Kind     string // e.g. "console", "net", "env", "fs.read", "fs.write", "clock", "ffi"
	Scope    string // e.g. "api.stripe.com", "./data", "STRIPE_KEY"
	HasScope bool   // true if (...) was provided
	Wildcard bool   // true if (*) was provided
	Span     diag.Span
}

func (p Permission) GetSpan() diag.Span { return p.Span }

// Param represents a function parameter (`name: Type` or `mut name: Type`).
type Param struct {
	Mutable bool
	Name    string
	Type    TypeExpr
	Span    diag.Span
}

func (p Param) GetSpan() diag.Span { return p.Span }

// FnDecl represents a function declaration.
type FnDecl struct {
	Pub         bool
	Name        string
	Params      []Param
	ReturnType  TypeExpr // nil means Void / unit
	Permissions []Permission
	Body        *BlockStmt
	Span        diag.Span
}

func (d *FnDecl) GetSpan() diag.Span { return d.Span }
func (d *FnDecl) declNode()          {}

// FieldDecl represents a field in a struct declaration.
type FieldDecl struct {
	Pub  bool
	Name string
	Type TypeExpr
	Span diag.Span
}

func (f FieldDecl) GetSpan() diag.Span { return f.Span }

// StructDecl represents `struct User { name: String, age: Int }`.
type StructDecl struct {
	Pub    bool
	Name   string
	Fields []FieldDecl
	Span   diag.Span
}

func (d *StructDecl) GetSpan() diag.Span { return d.Span }
func (d *StructDecl) declNode()          {}

// EnumVariant represents a single variant of an enum, optionally with payload types.
type EnumVariant struct {
	Name   string
	Fields []TypeExpr
	Span   diag.Span
}

func (v EnumVariant) GetSpan() diag.Span { return v.Span }

// EnumDecl represents `enum Status { Active, Suspended(String) }`.
type EnumDecl struct {
	Pub      bool
	Name     string
	Variants []EnumVariant
	Span     diag.Span
}

func (d *EnumDecl) GetSpan() diag.Span { return d.Span }
func (d *EnumDecl) declNode()          {}

// NamedType represents a type reference such as `Int`, `List<String>`, `Result<String, Error>`.
type NamedType struct {
	Name string
	Args []TypeExpr
	Span diag.Span
}

func (t *NamedType) GetSpan() diag.Span { return t.Span }
func (t *NamedType) typeNode()          {}

// BlockStmt represents `{ stmt1 \n stmt2 }`.
type BlockStmt struct {
	Stmts []Stmt
	Span  diag.Span
}

func (s *BlockStmt) GetSpan() diag.Span { return s.Span }
func (s *BlockStmt) stmtNode()          {}

// LetStmt represents `let x = 1` or `let mut x: Int = 1`.
type LetStmt struct {
	Mutable bool
	Name    string
	Type    TypeExpr // optional (nil if inferred)
	Value   Expr
	Span    diag.Span
}

func (s *LetStmt) GetSpan() diag.Span { return s.Span }
func (s *LetStmt) stmtNode()          {}

// AssignStmt represents `x = 2`, `x += 1`, `arr[0] = 5`, `user.age = 30`.
type AssignStmt struct {
	Target Expr
	Op     lexer.TokenType
	Value  Expr
	Span   diag.Span
}

func (s *AssignStmt) GetSpan() diag.Span { return s.Span }
func (s *AssignStmt) stmtNode()          {}

// ReturnStmt represents `return` or `return expr`.
type ReturnStmt struct {
	Value Expr // optional (nil for bare return)
	Span  diag.Span
}

func (s *ReturnStmt) GetSpan() diag.Span { return s.Span }
func (s *ReturnStmt) stmtNode()          {}

// BreakStmt represents `break`.
type BreakStmt struct {
	Span diag.Span
}

func (s *BreakStmt) GetSpan() diag.Span { return s.Span }
func (s *BreakStmt) stmtNode()          {}

// ContinueStmt represents `continue`.
type ContinueStmt struct {
	Span diag.Span
}

func (s *ContinueStmt) GetSpan() diag.Span { return s.Span }
func (s *ContinueStmt) stmtNode()          {}

// IfStmt represents `if cond { ... } else if ... { ... } else { ... }`.
type IfStmt struct {
	Cond Expr
	Then *BlockStmt
	Else Stmt // nil, *BlockStmt, or *IfStmt
	Span diag.Span
}

func (s *IfStmt) GetSpan() diag.Span { return s.Span }
func (s *IfStmt) stmtNode()          {}

// WhileStmt represents `while cond { ... }`.
type WhileStmt struct {
	Cond Expr
	Body *BlockStmt
	Span diag.Span
}

func (s *WhileStmt) GetSpan() diag.Span { return s.Span }
func (s *WhileStmt) stmtNode()          {}

// ForStmt represents `for item in collection { ... }`.
type ForStmt struct {
	Var  string
	Iter Expr
	Body *BlockStmt
	Span diag.Span
}

func (s *ForStmt) GetSpan() diag.Span { return s.Span }
func (s *ForStmt) stmtNode()          {}

// ExprStmt wraps an expression used as a statement.
type ExprStmt struct {
	Expr Expr
	Span diag.Span
}

func (s *ExprStmt) GetSpan() diag.Span { return s.Span }
func (s *ExprStmt) stmtNode()          {}

// --- Expressions ---

type IntLit struct {
	Raw  string
	Span diag.Span
}

func (e *IntLit) GetSpan() diag.Span { return e.Span }
func (e *IntLit) exprNode()          {}

type FloatLit struct {
	Raw  string
	Span diag.Span
}

func (e *FloatLit) GetSpan() diag.Span { return e.Span }
func (e *FloatLit) exprNode()          {}

type StringLit struct {
	Value string
	Span  diag.Span
}

func (e *StringLit) GetSpan() diag.Span { return e.Span }
func (e *StringLit) exprNode()          {}

type BoolLit struct {
	Value bool
	Span  diag.Span
}

func (e *BoolLit) GetSpan() diag.Span { return e.Span }
func (e *BoolLit) exprNode()          {}

type Ident struct {
	Name string
	Span diag.Span
}

func (e *Ident) GetSpan() diag.Span { return e.Span }
func (e *Ident) exprNode()          {}

type UnaryExpr struct {
	Op      lexer.TokenType
	Operand Expr
	Span    diag.Span
}

func (e *UnaryExpr) GetSpan() diag.Span { return e.Span }
func (e *UnaryExpr) exprNode()          {}

type BinaryExpr struct {
	Left  Expr
	Op    lexer.TokenType
	Right Expr
	Span  diag.Span
}

func (e *BinaryExpr) GetSpan() diag.Span { return e.Span }
func (e *BinaryExpr) exprNode()          {}

type CallExpr struct {
	Callee Expr
	Args   []Expr
	Span   diag.Span
}

func (e *CallExpr) GetSpan() diag.Span { return e.Span }
func (e *CallExpr) exprNode()          {}

type FieldExpr struct {
	Object Expr
	Field  string
	Span   diag.Span
}

func (e *FieldExpr) GetSpan() diag.Span { return e.Span }
func (e *FieldExpr) exprNode()          {}

type IndexExpr struct {
	Object Expr
	Index  Expr
	Span   diag.Span
}

func (e *IndexExpr) GetSpan() diag.Span { return e.Span }
func (e *IndexExpr) exprNode()          {}

type TryExpr struct {
	Expr Expr
	Span diag.Span
}

func (e *TryExpr) GetSpan() diag.Span { return e.Span }
func (e *TryExpr) exprNode()          {}

type ListLit struct {
	Elements []Expr
	Span     diag.Span
}

func (e *ListLit) GetSpan() diag.Span { return e.Span }
func (e *ListLit) exprNode()          {}

type StructFieldInit struct {
	Name  string
	Value Expr
	Span  diag.Span
}

type StructLit struct {
	TypeName string
	Fields   []StructFieldInit
	Span     diag.Span
}

func (e *StructLit) GetSpan() diag.Span { return e.Span }
func (e *StructLit) exprNode()          {}

// Pattern represents a pattern in a match arm (e.g., `Some(x)`, `None`, `42`, `_`, `Status::Active`).
type Pattern struct {
	Kind     string   // "wildcard", "ident", "variant", "int", "string", "bool"
	TypeName string   // optional enum prefix e.g. "Status"
	Name     string   // variant name or variable binding
	Bindings []string // payload bindings e.g. ["x"] in Some(x)
	Literal  string   // literal value for int/string/bool
	Span     diag.Span
}

type MatchArm struct {
	Pattern Pattern
	Body    Expr      // either single expression...
	Block   *BlockStmt // ...or block body
	Span    diag.Span
}

type MatchExpr struct {
	Subject Expr
	Arms    []MatchArm
	Span    diag.Span
}

func (e *MatchExpr) GetSpan() diag.Span { return e.Span }
func (e *MatchExpr) exprNode()          {}
