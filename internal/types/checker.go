package types

import (
	"fmt"
	"strconv"
	"strings"

	"kova/internal/ast"
	"kova/internal/diag"
	"kova/internal/lexer"
)

// Info holds resolved type information produced by the type checker for later compiler phases.
type Info struct {
	ExprTypes map[ast.Expr]Type
	Structs   map[string]*StructType
	Enums     map[string]*EnumType
	Functions map[string]*FnType
}

type varEntry struct {
	typ     Type
	mutable bool
}

type scope struct {
	parent *scope
	vars   map[string]varEntry
}

func newScope(parent *scope) *scope {
	return &scope{parent: parent, vars: make(map[string]varEntry)}
}

func (s *scope) lookup(name string) (varEntry, bool) {
	for cur := s; cur != nil; cur = cur.parent {
		if v, ok := cur.vars[name]; ok {
			return v, true
		}
	}
	return varEntry{}, false
}

// Checker performs static type checking, null-safety verification, and exhaustiveness checking.
type Checker struct {
	pkgName     string
	diags       *diag.Bag
	info        *Info
	modules     map[string]*ModuleType
	curFnReturn Type
	loopDepth   int
}

// Check type-checks an AST program and returns resolved type Info.
func Check(prog *ast.Program, diags *diag.Bag) *Info {
	return CheckWithPkg("", prog, nil, diags)
}

// CheckWithModules type-checks a program with optional extra imported modules.
func CheckWithModules(prog *ast.Program, extraModules map[string]*ModuleType, diags *diag.Bag) *Info {
	return CheckWithPkg("", prog, extraModules, diags)
}

// CheckWithPkg type-checks a package (with canonical pkgName) and optional imported modules.
func CheckWithPkg(pkgName string, prog *ast.Program, extraModules map[string]*ModuleType, diags *diag.Bag) *Info {
	if diags == nil {
		diags = &diag.Bag{}
	}
	c := &Checker{
		pkgName: pkgName,
		diags:   diags,
		info: &Info{
			ExprTypes: make(map[ast.Expr]Type),
			Structs:   make(map[string]*StructType),
			Enums:     make(map[string]*EnumType),
			Functions: make(map[string]*FnType),
		},
		modules: builtinModules(),
	}
	for k, v := range extraModules {
		c.modules[k] = v
	}

	c.checkProgram(prog)
	return c.info
}

func builtinModules() map[string]*ModuleType {
	return map[string]*ModuleType{
		"console": {
			Name: "console",
			Members: map[string]Type{
				"println":   &FnType{Name: "console.println", Params: []ParamInfo{{Name: "msg", Type: String}}, Return: Void},
				"print":     &FnType{Name: "console.print", Params: []ParamInfo{{Name: "msg", Type: String}}, Return: Void},
				"print_int": &FnType{Name: "console.print_int", Params: []ParamInfo{{Name: "n", Type: Int}}, Return: Void},
			},
		},
		"env": {
			Name: "env",
			Members: map[string]Type{
				"get": &FnType{Name: "env.get", Params: []ParamInfo{{Name: "key", Type: String}}, Return: &ResultType{Ok: String, Err: String}},
			},
		},
		"net": {
			Name: "net",
			Members: map[string]Type{
				"get":  &FnType{Name: "net.get", Params: []ParamInfo{{Name: "url", Type: String}}, Return: &ResultType{Ok: String, Err: String}},
				"post": &FnType{Name: "net.post", Params: []ParamInfo{{Name: "url", Type: String}, {Name: "body", Type: String}}, Return: &ResultType{Ok: String, Err: String}},
			},
		},
		"fs": {
			Name: "fs",
			Members: map[string]Type{
				"read":  &FnType{Name: "fs.read", Params: []ParamInfo{{Name: "path", Type: String}}, Return: &ResultType{Ok: String, Err: String}},
				"write": &FnType{Name: "fs.write", Params: []ParamInfo{{Name: "path", Type: String}, {Name: "data", Type: String}}, Return: &ResultType{Ok: Bool, Err: String}},
			},
		},
		"clock": {
			Name: "clock",
			Members: map[string]Type{
				"now": &FnType{Name: "clock.now", Params: nil, Return: Int},
			},
		},
		"str": {
			Name: "str",
			Members: map[string]Type{
				"contains":    &FnType{Name: "str.contains", Params: []ParamInfo{{Name: "s", Type: String}, {Name: "sub", Type: String}}, Return: Bool},
				"starts_with": &FnType{Name: "str.starts_with", Params: []ParamInfo{{Name: "s", Type: String}, {Name: "prefix", Type: String}}, Return: Bool},
				"ends_with":   &FnType{Name: "str.ends_with", Params: []ParamInfo{{Name: "s", Type: String}, {Name: "suffix", Type: String}}, Return: Bool},
				"trim":        &FnType{Name: "str.trim", Params: []ParamInfo{{Name: "s", Type: String}}, Return: String},
				"to_upper":    &FnType{Name: "str.to_upper", Params: []ParamInfo{{Name: "s", Type: String}}, Return: String},
				"to_lower":    &FnType{Name: "str.to_lower", Params: []ParamInfo{{Name: "s", Type: String}}, Return: String},
				"from_int":    &FnType{Name: "str.from_int", Params: []ParamInfo{{Name: "n", Type: Int}}, Return: String},
				"to_int":      &FnType{Name: "str.to_int", Params: []ParamInfo{{Name: "s", Type: String}}, Return: &ResultType{Ok: Int, Err: String}},
			},
		},
		"json": {
			Name: "json",
			Members: map[string]Type{
				"encode_map":    &FnType{Name: "json.encode_map", Params: []ParamInfo{{Name: "m", Type: &MapType{Key: String, Val: String}}}, Return: String},
				"decode_object": &FnType{Name: "json.decode_object", Params: []ParamInfo{{Name: "raw", Type: String}}, Return: &ResultType{Ok: &MapType{Key: String, Val: String}, Err: String}},
				"get_string":    &FnType{Name: "json.get_string", Params: []ParamInfo{{Name: "raw", Type: String}, {Name: "key", Type: String}}, Return: &ResultType{Ok: String, Err: String}},
			},
		},
	}
}

func (c *Checker) checkProgram(prog *ast.Program) {
	// Pass 1a: Register struct and enum names first so types can reference each other
	for _, decl := range prog.Decls {
		switch d := decl.(type) {
		case *ast.StructDecl:
			if _, exists := c.info.Structs[d.Name]; exists {
				c.diags.Error("E201", "TYPE", fmt.Sprintf("Duplicate struct declaration `%s`.", d.Name), d.Span, "Rename one of the structs.")
				continue
			}
			c.info.Structs[d.Name] = &StructType{Pkg: c.pkgName, Name: d.Name, Fields: make(map[string]Type)}
		case *ast.EnumDecl:
			if _, exists := c.info.Enums[d.Name]; exists {
				c.diags.Error("E201", "TYPE", fmt.Sprintf("Duplicate enum declaration `%s`.", d.Name), d.Span, "Rename one of the enums.")
				continue
			}
			c.info.Enums[d.Name] = &EnumType{Pkg: c.pkgName, Name: d.Name, Variants: make(map[string][]Type)}
		}
	}

	// Pass 1b: Resolve struct fields, enum variants, and function signatures
	for _, decl := range prog.Decls {
		switch d := decl.(type) {
		case *ast.StructDecl:
			st := c.info.Structs[d.Name]
			for _, f := range d.Fields {
				if _, dup := st.Fields[f.Name]; dup {
					c.diags.Error("E202", "TYPE", fmt.Sprintf("Duplicate field `%s` in struct `%s`.", f.Name, d.Name), f.Span, "")
					continue
				}
				ft := c.resolveType(f.Type)
				st.Fields[f.Name] = ft
				st.FieldOrder = append(st.FieldOrder, f.Name)
			}
		case *ast.EnumDecl:
			et := c.info.Enums[d.Name]
			for _, v := range d.Variants {
				if _, dup := et.Variants[v.Name]; dup {
					c.diags.Error("E202", "TYPE", fmt.Sprintf("Duplicate variant `%s` in enum `%s`.", v.Name, d.Name), v.Span, "")
					continue
				}
				var payload []Type
				for _, pt := range v.Fields {
					payload = append(payload, c.resolveType(pt))
				}
				et.Variants[v.Name] = payload
				et.VariantOrder = append(et.VariantOrder, v.Name)
			}
		case *ast.FnDecl:
			if _, exists := c.info.Functions[d.Name]; exists {
				c.diags.Error("E201", "TYPE", fmt.Sprintf("Duplicate function declaration `%s`.", d.Name), d.Span, "Rename one of the functions.")
				continue
			}
			seenParams := make(map[string]bool)
			var params []ParamInfo
			for _, p := range d.Params {
				if seenParams[p.Name] {
					c.diags.Error("E202", "TYPE", fmt.Sprintf("Duplicate parameter `%s` in function `%s`.", p.Name, d.Name), p.Span, "")
				}
				seenParams[p.Name] = true
				params = append(params, ParamInfo{
					Name:    p.Name,
					Mutable: p.Mutable,
					Type:    c.resolveType(p.Type),
				})
			}
			ret := Type(Void)
			if d.ReturnType != nil {
				ret = c.resolveType(d.ReturnType)
			}
			c.info.Functions[d.Name] = &FnType{Name: d.Name, Params: params, Return: ret}
		}
	}

	// Pass 1c: Detect infinite-size recursive struct cycles (H3)
	c.checkStructCycles(prog)

	// Pass 2: Type-check function bodies
	for _, decl := range prog.Decls {
		if fn, ok := decl.(*ast.FnDecl); ok {
			c.checkFn(fn)
		}
	}
}

func (c *Checker) checkStructCycles(prog *ast.Program) {
	// 0 = unvisited, 1 = visiting, 2 = done
	state := make(map[string]int)
	spans := make(map[string]diag.Span)
	for _, decl := range prog.Decls {
		if sd, ok := decl.(*ast.StructDecl); ok {
			spans[sd.Name] = sd.Span
		}
	}
	var visit func(name string) bool
	visit = func(name string) bool {
		if state[name] == 1 {
			return true
		}
		if state[name] == 2 {
			return false
		}
		state[name] = 1
		if st, ok := c.info.Structs[name]; ok {
			for _, fname := range st.FieldOrder {
				if ft, ok := st.Fields[fname].(*StructType); ok {
					if visit(ft.Name) {
						c.diags.Error(
							"E227",
							"TYPE",
							fmt.Sprintf("Recursive struct `%s` has infinite size (contains `%s` directly by value).", name, ft.Name),
							spans[name],
							"Break the direct value cycle between structs.",
						)
						state[name] = 2
						return false
					}
				}
			}
		}
		state[name] = 2
		return false
	}
	for _, decl := range prog.Decls {
		if sd, ok := decl.(*ast.StructDecl); ok {
			visit(sd.Name)
		}
	}
}

func (c *Checker) resolveType(te ast.TypeExpr) Type {
	if te == nil {
		return Void
	}
	nt, ok := te.(*ast.NamedType)
	if !ok {
		return ErrT
	}
	switch nt.Name {
	case "Int":
		if len(nt.Args) != 0 {
			c.diags.Error("E203", "TYPE", "`Int` does not take type arguments.", nt.Span, "")
		}
		return Int
	case "Float":
		if len(nt.Args) != 0 {
			c.diags.Error("E203", "TYPE", "`Float` does not take type arguments.", nt.Span, "")
		}
		return Float
	case "Bool":
		if len(nt.Args) != 0 {
			c.diags.Error("E203", "TYPE", "`Bool` does not take type arguments.", nt.Span, "")
		}
		return Bool
	case "String":
		if len(nt.Args) != 0 {
			c.diags.Error("E203", "TYPE", "`String` does not take type arguments.", nt.Span, "")
		}
		return String
	case "Void":
		return Void
	case "List":
		if len(nt.Args) != 1 {
			c.diags.Error("E203", "TYPE", "`List` requires exactly 1 type argument (e.g. `List<Int>`).", nt.Span, "")
			return ErrT
		}
		elem := c.resolveType(nt.Args[0])
		if !IsError(elem) && !isSupportedListElem(elem) {
			c.diags.Error("E203", "TYPE", fmt.Sprintf("`List<%s>` is not supported yet (supported elements: primitives, Struct, Enum, or `List<primitive>`).", elem), nt.Span, "")
			return ErrT
		}
		return &ListType{Elem: elem}
	case "Map":
		if len(nt.Args) != 2 {
			c.diags.Error("E203", "TYPE", "`Map` requires exactly 2 type arguments (e.g. `Map<String, Int>`).", nt.Span, "")
			return ErrT
		}
		kt := c.resolveType(nt.Args[0])
		vt := c.resolveType(nt.Args[1])
		if !IsError(kt) && !kt.Equals(String) && !kt.Equals(Int) {
			c.diags.Error("E203", "TYPE", fmt.Sprintf("Map key type `%s` is not supported (use `String` or `Int`).", kt), nt.Args[0].GetSpan(), "")
			return ErrT
		}
		if !IsError(vt) && !vt.Equals(Int) && !vt.Equals(Float) && !vt.Equals(Bool) && !vt.Equals(String) {
			c.diags.Error("E203", "TYPE", fmt.Sprintf("Map value type `%s` is not supported (use `Int`, `Float`, `Bool`, or `String`).", vt), nt.Args[1].GetSpan(), "")
			return ErrT
		}
		return &MapType{Key: kt, Val: vt}
	case "Option":
		if len(nt.Args) != 1 {
			c.diags.Error("E203", "TYPE", "`Option` requires exactly 1 type argument (e.g. `Option<String>`).", nt.Span, "")
			return ErrT
		}
		inner := c.resolveType(nt.Args[0])
		if !IsError(inner) && !isSupportedOptionInner(inner) {
			c.diags.Error("E203", "TYPE", fmt.Sprintf("`Option<%s>` is not supported yet (supported inner types: primitives, Struct, or Enum).", inner), nt.Span, "")
			return ErrT
		}
		return &OptionType{Inner: inner}
	case "Result":
		if len(nt.Args) != 2 {
			c.diags.Error("E203", "TYPE", "`Result` requires exactly 2 type arguments (e.g. `Result<Int, String>`).", nt.Span, "")
			return ErrT
		}
		okT := c.resolveType(nt.Args[0])
		errT := c.resolveType(nt.Args[1])
		if !IsError(okT) && !isSupportedResultOk(okT) {
			c.diags.Error("E203", "TYPE", fmt.Sprintf("`Result<%s, ...>` is not supported yet (supported Ok types: primitives, Struct, Enum, or `Map<String, String>`).", okT), nt.Span, "")
			return ErrT
		}
		if !IsError(errT) && !errT.Equals(String) {
			c.diags.Error("E203", "TYPE", fmt.Sprintf("`Result` error type must be `String`, got `%s`.", errT), nt.Args[1].GetSpan(), "Use `Result<T, String>`.")
			return ErrT
		}
		return &ResultType{Ok: okT, Err: errT}
	default:
		if st, ok := c.info.Structs[nt.Name]; ok {
			return st
		}
		if et, ok := c.info.Enums[nt.Name]; ok {
			return et
		}
		c.diags.Error("E204", "TYPE", fmt.Sprintf("Unknown type `%s`.", nt.Name), nt.Span, "Check the spelling or define the struct/enum before using it.")
		return ErrT
	}
}

func (c *Checker) checkFn(fn *ast.FnDecl) {
	sig := c.info.Functions[fn.Name]
	if sig == nil {
		return
	}
	c.curFnReturn = sig.Return
	sc := newScope(nil)
	for i, p := range sig.Params {
		if _, exists := sc.vars[p.Name]; exists {
			span := fn.Span
			if i < len(fn.Params) {
				span = fn.Params[i].Span
			}
			c.diags.Error("E202", "TYPE", fmt.Sprintf("Duplicate parameter `%s` in function `%s`.", p.Name, fn.Name), span, "Each parameter must have a unique name.")
		}
		sc.vars[p.Name] = varEntry{typ: p.Type, mutable: p.Mutable}
	}

	// Check function body in the same scope as parameters (matching C11 function-block scope)
	returns := false
	for _, stmt := range fn.Body.Stmts {
		if c.checkStmt(stmt, sc) {
			returns = true
		}
	}
	if !sig.Return.Equals(Void) && !IsError(sig.Return) && !returns {
		c.diags.Error(
			"E205",
			"TYPE",
			fmt.Sprintf("Function `%s` must return a value of type `%s` on all control-flow paths.", fn.Name, sig.Return),
			fn.Span,
			"Add a `return` statement covering every branch.",
		)
	}
}

func (c *Checker) checkBlock(blk *ast.BlockStmt, parent *scope) bool {
	sc := newScope(parent)
	alwaysReturns := false
	for _, stmt := range blk.Stmts {
		if c.checkStmt(stmt, sc) {
			alwaysReturns = true
		}
	}
	return alwaysReturns
}

func (c *Checker) checkStmt(stmt ast.Stmt, sc *scope) bool {
	switch s := stmt.(type) {
	case *ast.LetStmt:
		// Round 3 fix: reject duplicate `let` variable declaration in the SAME block scope (inner block shadowing remains allowed)
		if s.Name != "_" {
			if _, exists := sc.vars[s.Name]; exists {
				c.diags.Error("E202", "TYPE", fmt.Sprintf("Variable `%s` is already declared in this scope.", s.Name), s.Span, "Use a different name or reassign with `let mut`.")
			}
		}
		var expected Type
		if s.Type != nil {
			expected = c.resolveType(s.Type)
		}
		valType := c.checkExpr(s.Value, sc, expected)
		finalType := valType
		if expected != nil && !IsError(expected) {
			if !valType.Equals(expected) {
				c.diags.Error(
					"E206",
					"TYPE",
					fmt.Sprintf("Cannot assign value of type `%s` to variable `%s` of type `%s`.", valType, s.Name, expected),
					s.Value.GetSpan(),
					"",
				)
			}
			finalType = expected
		}
		if s.Name != "_" && !IsError(finalType) && finalType.Equals(Void) {
			c.diags.Error("E206", "TYPE", fmt.Sprintf("Cannot bind `Void` value to variable `%s`.", s.Name), s.Value.GetSpan(), "Call void functions as statements without `let`.")
			finalType = ErrT
		}
		sc.vars[s.Name] = varEntry{typ: finalType, mutable: s.Mutable}
		return false

	case *ast.AssignStmt:
		targetType := c.checkExpr(s.Target, sc, nil)
		// Check mutability of root variable
		if rootIdent := rootIdentifier(s.Target); rootIdent != nil {
			if entry, ok := sc.lookup(rootIdent.Name); ok && !entry.mutable {
				c.diags.Error(
					"E207",
					"TYPE",
					fmt.Sprintf("Cannot mutate immutable variable `%s`.", rootIdent.Name),
					s.Target.GetSpan(),
					fmt.Sprintf("Declare `%s` with `let mut` or `mut` parameter if mutation is intended.", rootIdent.Name),
				)
			}
		} else {
			c.diags.Error("E207", "TYPE", "Invalid assignment target.", s.Target.GetSpan(), "You can only assign to variables, struct fields, or list elements.")
		}
		valType := c.checkExpr(s.Value, sc, targetType)
		if s.Op != lexer.ASSIGN {
			if !targetType.Equals(Int) && !targetType.Equals(Float) {
				c.diags.Error("E208", "TYPE", fmt.Sprintf("Compound assignment `%s` requires numeric type, got `%s`.", s.Op, targetType), s.Span, "")
			}
		}
		if !targetType.Equals(valType) {
			c.diags.Error("E206", "TYPE", fmt.Sprintf("Type mismatch in assignment: cannot assign `%s` to `%s`.", valType, targetType), s.Value.GetSpan(), "")
		}
		return false

	case *ast.ReturnStmt:
		if s.Value == nil {
			if !c.curFnReturn.Equals(Void) {
				c.diags.Error("E209", "TYPE", fmt.Sprintf("Missing return value: expected `%s`.", c.curFnReturn), s.Span, "")
			}
			return true
		}
		valType := c.checkExpr(s.Value, sc, c.curFnReturn)
		if !valType.Equals(c.curFnReturn) {
			c.diags.Error("E209", "TYPE", fmt.Sprintf("Return type mismatch: expected `%s`, got `%s`.", c.curFnReturn, valType), s.Value.GetSpan(), "")
		}
		return true

	case *ast.BreakStmt:
		if c.loopDepth == 0 {
			c.diags.Error("E210", "TYPE", "`break` can only be used inside a loop.", s.Span, "")
		}
		return false

	case *ast.ContinueStmt:
		if c.loopDepth == 0 {
			c.diags.Error("E210", "TYPE", "`continue` can only be used inside a loop.", s.Span, "")
		}
		return false

	case *ast.IfStmt:
		condType := c.checkExpr(s.Cond, sc, Bool)
		if !condType.Equals(Bool) {
			c.diags.Error("E211", "TYPE", fmt.Sprintf("`if` condition must be `Bool`, got `%s`.", condType), s.Cond.GetSpan(), "Kova does not allow implicit truthiness; write an explicit comparison.")
		}
		thenRet := c.checkBlock(s.Then, sc)
		elseRet := false
		if s.Else != nil {
			switch e := s.Else.(type) {
			case *ast.BlockStmt:
				elseRet = c.checkBlock(e, sc)
			case *ast.IfStmt:
				elseRet = c.checkStmt(e, sc)
			}
		}
		return thenRet && elseRet

	case *ast.WhileStmt:
		condType := c.checkExpr(s.Cond, sc, Bool)
		if !condType.Equals(Bool) {
			c.diags.Error("E211", "TYPE", fmt.Sprintf("`while` condition must be `Bool`, got `%s`.", condType), s.Cond.GetSpan(), "")
		}
		c.loopDepth++
		c.checkBlock(s.Body, sc)
		c.loopDepth--
		return false

	case *ast.ForStmt:
		iterType := c.checkExpr(s.Iter, sc, nil)
		var elemType Type = ErrT
		if iterType.Equals(Range) {
			elemType = Int
		} else if lt, ok := iterType.(*ListType); ok {
			elemType = lt.Elem
		} else if !IsError(iterType) {
			c.diags.Error("E212", "TYPE", fmt.Sprintf("Cannot iterate over type `%s`.", iterType), s.Iter.GetSpan(), "Use a `List<T>` or an integer range like `0..10`.")
		}
		loopScope := newScope(sc)
		loopScope.vars[s.Var] = varEntry{typ: elemType, mutable: false}
		c.loopDepth++
		c.checkBlock(s.Body, loopScope)
		c.loopDepth--
		return false

	case *ast.ExprStmt:
		c.checkExpr(s.Expr, sc, nil)
		return false
	}
	return false
}

func rootIdentifier(e ast.Expr) *ast.Ident {
	switch cur := e.(type) {
	case *ast.Ident:
		return cur
	case *ast.FieldExpr:
		return rootIdentifier(cur.Object)
	case *ast.IndexExpr:
		return rootIdentifier(cur.Object)
	default:
		return nil
	}
}

func (c *Checker) checkExpr(expr ast.Expr, sc *scope, expected Type) Type {
	if expr == nil {
		return ErrT
	}
	t := c.evalExpr(expr, sc, expected)
	c.info.ExprTypes[expr] = t
	return t
}

func (c *Checker) evalExpr(expr ast.Expr, sc *scope, expected Type) Type {
	switch e := expr.(type) {
	case *ast.IntLit:
		raw := strings.ReplaceAll(e.Raw, "_", "")
		if _, err := strconv.ParseInt(raw, 0, 64); err != nil {
			c.diags.Error("E226", "TYPE", fmt.Sprintf("Integer literal `%s` is out of 64-bit signed range.", e.Raw), e.Span, "Signed 64-bit integers range from -9223372036854775808 to 9223372036854775807.")
			return ErrT
		}
		return Int
	case *ast.FloatLit:
		return Float
	case *ast.StringLit:
		return String
	case *ast.BoolLit:
		return Bool
	case *ast.Ident:
		if e.Name == "None" {
			if opt, ok := expected.(*OptionType); ok {
				return opt
			}
			c.diags.Error("E213", "TYPE", "Cannot infer type for `None`.", e.Span, "Add a type annotation, e.g. `let x: Option<Int> = None`.")
			return ErrT
		}
		if v, ok := sc.lookup(e.Name); ok {
			return v.typ
		}
		if fn, ok := c.info.Functions[e.Name]; ok {
			return fn
		}
		if mod, ok := c.modules[e.Name]; ok {
			return mod
		}
		if et, ok := c.info.Enums[e.Name]; ok {
			return et
		}
		c.diags.Error("E214", "TYPE", fmt.Sprintf("Undefined identifier `%s`.", e.Name), e.Span, "")
		return ErrT

	case *ast.UnaryExpr:
		// Allow -9223372036854775808 (INT64_MIN) without triggering E226 on the positive magnitude
		if e.Op == lexer.MINUS {
			if il, ok := e.Operand.(*ast.IntLit); ok && strings.ReplaceAll(il.Raw, "_", "") == "9223372036854775808" {
				c.info.ExprTypes[il] = Int
				return Int
			}
		}
		opT := c.checkExpr(e.Operand, sc, nil)
		switch e.Op {
		case lexer.MINUS:
			if !opT.Equals(Int) && !opT.Equals(Float) {
				c.diags.Error("E215", "TYPE", fmt.Sprintf("Unary `-` requires `Int` or `Float`, got `%s`.", opT), e.Span, "")
				return ErrT
			}
			return opT
		case lexer.BANG:
			if !opT.Equals(Bool) {
				c.diags.Error("E215", "TYPE", fmt.Sprintf("Unary `!` requires `Bool`, got `%s`.", opT), e.Span, "")
				return ErrT
			}
			return Bool
		}
		return ErrT

	case *ast.BinaryExpr:
		lt := c.checkExpr(e.Left, sc, nil)
		rt := c.checkExpr(e.Right, sc, nil)
		if IsError(lt) || IsError(rt) {
			return ErrT
		}
		switch e.Op {
		case lexer.PLUS:
			if lt.Equals(String) && rt.Equals(String) {
				return String
			}
			if (lt.Equals(Int) || lt.Equals(Float)) && lt.Equals(rt) {
				return lt
			}
			c.diags.Error("E216", "TYPE", fmt.Sprintf("Cannot apply `+` to `%s` and `%s`.", lt, rt), e.Span, "Operands must be matching numeric types or both `String`.")
			return ErrT
		case lexer.MINUS, lexer.STAR, lexer.SLASH:
			if (lt.Equals(Int) || lt.Equals(Float)) && lt.Equals(rt) {
				return lt
			}
			c.diags.Error("E216", "TYPE", fmt.Sprintf("Cannot apply `%s` to `%s` and `%s`.", e.Op, lt, rt), e.Span, "Operands must be matching `Int` or `Float` types.")
			return ErrT
		case lexer.PERCENT:
			if lt.Equals(Int) && rt.Equals(Int) {
				return Int
			}
			c.diags.Error("E216", "TYPE", fmt.Sprintf("Operator `%%` requires `Int` operands, got `%s` and `%s`.", lt, rt), e.Span, "")
			return ErrT
		case lexer.DOTDOT:
			if lt.Equals(Int) && rt.Equals(Int) {
				return Range
			}
			c.diags.Error("E216", "TYPE", fmt.Sprintf("Range `..` requires `Int` bounds, got `%s` and `%s`.", lt, rt), e.Span, "")
			return ErrT
		case lexer.LT, lexer.LTE, lexer.GT, lexer.GTE:
			if (lt.Equals(Int) || lt.Equals(Float)) && lt.Equals(rt) {
				return Bool
			}
			c.diags.Error("E216", "TYPE", fmt.Sprintf("Cannot compare `%s` and `%s` with `%s`.", lt, rt, e.Op), e.Span, "")
			return ErrT
		case lexer.EQ, lexer.NEQ:
			if lt.Equals(rt) {
				switch t := lt.(type) {
				case *PrimType:
					if t.Kind == PrimVoid {
						c.diags.Error("E216", "TYPE", fmt.Sprintf("Cannot compare `Void` values with `%s`.", e.Op), e.Span, "")
						return ErrT
					}
					return Bool
				case *EnumType:
					for _, fields := range t.Variants {
						if len(fields) > 0 {
							c.diags.Error("E216", "TYPE", fmt.Sprintf("Cannot use `%s` directly on enum `%s` with payload variants.", e.Op, t.Name), e.Span, "Use a `match` expression to inspect enum variants and payloads.")
							return ErrT
						}
					}
					return Bool
				default:
					c.diags.Error("E216", "TYPE", fmt.Sprintf("Cannot use `%s` directly on type `%s`.", e.Op, lt), e.Span, "Compare individual fields or elements, or use a `match` expression.")
					return ErrT
				}
			}
			c.diags.Error("E216", "TYPE", fmt.Sprintf("Cannot compare `%s` and `%s` for equality.", lt, rt), e.Span, "")
			return ErrT
		case lexer.AND, lexer.OR:
			if lt.Equals(Bool) && rt.Equals(Bool) {
				return Bool
			}
			c.diags.Error("E216", "TYPE", fmt.Sprintf("Logical operator `%s` requires `Bool` operands, got `%s` and `%s`.", e.Op, lt, rt), e.Span, "")
			return ErrT
		}
		return ErrT

	case *ast.CallExpr:
		return c.checkCall(e, sc, expected)

	case *ast.FieldExpr:
		objT := c.checkExpr(e.Object, sc, nil)
		if IsError(objT) {
			return ErrT
		}
		switch ot := objT.(type) {
		case *ModuleType:
			if m, ok := ot.Members[e.Field]; ok {
				return m
			}
			c.diags.Error("E217", "TYPE", fmt.Sprintf("Module `%s` has no member `%s`.", ot.Name, e.Field), e.Span, "")
			return ErrT
		case *StructType:
			if ft, ok := ot.Fields[e.Field]; ok {
				return ft
			}
			c.diags.Error("E217", "TYPE", fmt.Sprintf("Struct `%s` has no field `%s`.", ot.Name, e.Field), e.Span, "")
			return ErrT
		case *EnumType:
			payload, ok := ot.Variants[e.Field]
			if !ok {
				c.diags.Error("E217", "TYPE", fmt.Sprintf("Enum `%s` has no variant `%s`.", ot.Name, e.Field), e.Span, "")
				return ErrT
			}
			if len(payload) == 0 {
				return ot
			}
			var params []ParamInfo
			for i, pt := range payload {
				params = append(params, ParamInfo{Name: fmt.Sprintf("arg%d", i), Type: pt})
			}
			return &FnType{Name: ot.Name + "::" + e.Field, Params: params, Return: ot}
		case *ListType:
			switch e.Field {
			case "len":
				return &FnType{Name: "List.len", Return: Int}
			case "push":
				// Mutability check on receiver
				if root := rootIdentifier(e.Object); root != nil {
					if v, ok := sc.lookup(root.Name); ok && !v.mutable {
						c.diags.Error("E207", "TYPE", fmt.Sprintf("Cannot call `.push()` on immutable list `%s`.", root.Name), e.Span, "Declare the list with `let mut`.")
					}
				}
				return &FnType{Name: "List.push", Params: []ParamInfo{{Name: "item", Type: ot.Elem}}, Return: Void}
			}
			c.diags.Error("E217", "TYPE", fmt.Sprintf("List has no method `%s`.", e.Field), e.Span, "")
			return ErrT
		case *MapType:
			switch e.Field {
			case "len":
				return &FnType{Name: "Map.len", Return: Int}
			case "has":
				return &FnType{Name: "Map.has", Params: []ParamInfo{{Name: "key", Type: ot.Key}}, Return: Bool}
			case "get":
				return &FnType{Name: "Map.get", Params: []ParamInfo{{Name: "key", Type: ot.Key}}, Return: &OptionType{Inner: ot.Val}}
			case "set":
				if root := rootIdentifier(e.Object); root != nil {
					if v, ok := sc.lookup(root.Name); ok && !v.mutable {
						c.diags.Error("E207", "TYPE", fmt.Sprintf("Cannot call `.set()` on immutable map `%s`.", root.Name), e.Span, "Declare the map with `let mut`.")
					}
				}
				return &FnType{Name: "Map.set", Params: []ParamInfo{{Name: "key", Type: ot.Key}, {Name: "val", Type: ot.Val}}, Return: Void}
			case "remove":
				if root := rootIdentifier(e.Object); root != nil {
					if v, ok := sc.lookup(root.Name); ok && !v.mutable {
						c.diags.Error("E207", "TYPE", fmt.Sprintf("Cannot call `.remove()` on immutable map `%s`.", root.Name), e.Span, "Declare the map with `let mut`.")
					}
				}
				return &FnType{Name: "Map.remove", Params: []ParamInfo{{Name: "key", Type: ot.Key}}, Return: Bool}
			}
			c.diags.Error("E217", "TYPE", fmt.Sprintf("Map has no method `%s`.", e.Field), e.Span, "")
			return ErrT
		case *PrimType:
			if ot.Kind == PrimString && e.Field == "len" {
				return &FnType{Name: "String.len", Return: Int}
			}
			c.diags.Error("E217", "TYPE", fmt.Sprintf("Type `%s` has no field or method `%s`.", ot, e.Field), e.Span, "")
			return ErrT
		default:
			c.diags.Error("E217", "TYPE", fmt.Sprintf("Type `%s` has no field `%s`.", objT, e.Field), e.Span, "")
			return ErrT
		}

	case *ast.IndexExpr:
		objT := c.checkExpr(e.Object, sc, nil)
		idxT := c.checkExpr(e.Index, sc, Int)
		if !idxT.Equals(Int) {
			c.diags.Error("E218", "TYPE", fmt.Sprintf("Index must be `Int`, got `%s`.", idxT), e.Index.GetSpan(), "")
		}
		if lt, ok := objT.(*ListType); ok {
			return lt.Elem
		}
		if !IsError(objT) {
			c.diags.Error("E218", "TYPE", fmt.Sprintf("Cannot index into type `%s`.", objT), e.Object.GetSpan(), "")
		}
		return ErrT

	case *ast.TryExpr:
		innerT := c.checkExpr(e.Expr, sc, nil)
		if IsError(innerT) {
			return ErrT
		}
		switch it := innerT.(type) {
		case *OptionType:
			if _, ok := c.curFnReturn.(*OptionType); !ok {
				c.diags.Error("E219", "TYPE", "Cannot use `?` on `Option` inside a function that does not return `Option`.", e.Span, "")
				return ErrT
			}
			return it.Inner
		case *ResultType:
			fnRet, ok := c.curFnReturn.(*ResultType)
			if !ok {
				c.diags.Error("E219", "TYPE", "Cannot use `?` on `Result` inside a function that does not return `Result`.", e.Span, "")
				return ErrT
			}
			if !it.Err.Equals(fnRet.Err) {
				c.diags.Error("E219", "TYPE", fmt.Sprintf("`?` error type mismatch: expression returns `%s`, function returns `%s`.", it.Err, fnRet.Err), e.Span, "")
				return ErrT
			}
			return it.Ok
		default:
			c.diags.Error("E219", "TYPE", fmt.Sprintf("Operator `?` can only be used on `Option` or `Result`, got `%s`.", innerT), e.Span, "")
			return ErrT
		}

	case *ast.ListLit:
		var elemExpected Type
		if lt, ok := expected.(*ListType); ok {
			elemExpected = lt.Elem
		}
		if len(e.Elements) == 0 {
			if elemExpected != nil {
				return &ListType{Elem: elemExpected}
			}
			c.diags.Error("E213", "TYPE", "Cannot infer element type of empty list `[]`.", e.Span, "Add a type annotation, e.g. `let items: List<Int> = []`.")
			return ErrT
		}
		firstT := c.checkExpr(e.Elements[0], sc, elemExpected)
		for i := 1; i < len(e.Elements); i++ {
			et := c.checkExpr(e.Elements[i], sc, firstT)
			if !et.Equals(firstT) {
				c.diags.Error("E220", "TYPE", fmt.Sprintf("List element type mismatch: expected `%s`, got `%s`.", firstT, et), e.Elements[i].GetSpan(), "")
			}
		}
		if !IsError(firstT) && !isSupportedListElem(firstT) {
			c.diags.Error("E203", "TYPE", fmt.Sprintf("`List<%s>` is not supported yet (supported elements: primitives, Struct, Enum, or `List<primitive>`).", firstT), e.Span, "")
			return ErrT
		}
		return &ListType{Elem: firstT}

	case *ast.StructLit:
		st, ok := c.info.Structs[e.TypeName]
		if !ok {
			c.diags.Error("E204", "TYPE", fmt.Sprintf("Unknown struct `%s`.", e.TypeName), e.Span, "")
			return ErrT
		}
		provided := make(map[string]bool)
		for _, f := range e.Fields {
			ft, ok := st.Fields[f.Name]
			if !ok {
				c.diags.Error("E217", "TYPE", fmt.Sprintf("Struct `%s` has no field `%s`.", e.TypeName, f.Name), f.Span, "")
				continue
			}
			if provided[f.Name] {
				c.diags.Error("E202", "TYPE", fmt.Sprintf("Duplicate field `%s` in struct literal.", f.Name), f.Span, "")
			}
			provided[f.Name] = true
			vt := c.checkExpr(f.Value, sc, ft)
			if !vt.Equals(ft) {
				c.diags.Error("E206", "TYPE", fmt.Sprintf("Field `%s` expects `%s`, got `%s`.", f.Name, ft, vt), f.Value.GetSpan(), "")
			}
		}
		for _, req := range st.FieldOrder {
			if !provided[req] {
				c.diags.Error("E221", "TYPE", fmt.Sprintf("Missing required field `%s` in struct literal `%s`.", req, e.TypeName), e.Span, "All struct fields must be initialized (Kova has no null/uninitialized values).")
			}
		}
		return st

	case *ast.MatchExpr:
		return c.checkMatch(e, sc, expected)
	}
	return ErrT
}

func (c *Checker) checkCall(e *ast.CallExpr, sc *scope, expected Type) Type {
	// Built-in Map::new() constructor (requires expected Map<K, V> type)
	if fe, ok := e.Callee.(*ast.FieldExpr); ok {
		if id, ok := fe.Object.(*ast.Ident); ok && id.Name == "Map" && fe.Field == "new" {
			if len(e.Args) != 0 {
				c.diags.Error("E222", "TYPE", "`Map::new()` takes no arguments.", e.Span, "")
				return ErrT
			}
			if mt, ok := expected.(*MapType); ok {
				return mt
			}
			c.diags.Error("E213", "TYPE", "Cannot infer key/value types for `Map::new()`.", e.Span, "Add a type annotation, e.g. `let mut m: Map<String, Int> = Map::new()`.")
			return ErrT
		}
	}

	// Built-in constructors: Some(x), Ok(x), Err(e)
	if id, ok := e.Callee.(*ast.Ident); ok {
		switch id.Name {
		case "Some":
			if len(e.Args) != 1 {
				c.diags.Error("E222", "TYPE", "`Some` expects exactly 1 argument.", e.Span, "")
				return ErrT
			}
			var innerExp Type
			if opt, ok := expected.(*OptionType); ok {
				innerExp = opt.Inner
			}
			vt := c.checkExpr(e.Args[0], sc, innerExp)
			if !IsError(vt) && !isSupportedOptionInner(vt) {
				c.diags.Error("E203", "TYPE", fmt.Sprintf("`Option<%s>` is not supported yet (supported inner types: primitives, Struct, or Enum).", vt), e.Span, "")
				return ErrT
			}
			return &OptionType{Inner: vt}
		case "Ok":
			if len(e.Args) != 1 {
				c.diags.Error("E222", "TYPE", "`Ok` expects exactly 1 argument.", e.Span, "")
				return ErrT
			}
			var okExp, errExp Type
			if res, ok := expected.(*ResultType); ok {
				okExp = res.Ok
				errExp = res.Err
			}
			vt := c.checkExpr(e.Args[0], sc, okExp)
			if !IsError(vt) && !isSupportedResultOk(vt) {
				c.diags.Error("E203", "TYPE", fmt.Sprintf("`Result<%s, ...>` is not supported yet (supported Ok types: primitives, Struct, Enum, or `Map<String, String>`).", vt), e.Span, "")
				return ErrT
			}
			if errExp == nil {
				errExp = String // fallback if not constrained
			}
			return &ResultType{Ok: vt, Err: errExp}
		case "Err":
			if len(e.Args) != 1 {
				c.diags.Error("E222", "TYPE", "`Err` expects exactly 1 argument.", e.Span, "")
				return ErrT
			}
			var okExp, errExp Type
			if res, ok := expected.(*ResultType); ok {
				okExp = res.Ok
				errExp = res.Err
			}
			et := c.checkExpr(e.Args[0], sc, errExp)
			if okExp == nil {
				okExp = Void
			}
			return &ResultType{Ok: okExp, Err: et}
		}
	}

	calleeT := c.checkExpr(e.Callee, sc, nil)
	if IsError(calleeT) {
		return ErrT
	}
	fnT, ok := calleeT.(*FnType)
	if !ok {
		c.diags.Error("E222", "TYPE", fmt.Sprintf("Cannot call value of non-function type `%s`.", calleeT), e.Callee.GetSpan(), "")
		return ErrT
	}
	if len(e.Args) != len(fnT.Params) {
		c.diags.Error("E222", "TYPE", fmt.Sprintf("Function `%s` expects %d argument(s), got %d.", fnT.Name, len(fnT.Params), len(e.Args)), e.Span, "")
		return fnT.Return
	}
	for i, arg := range e.Args {
		param := fnT.Params[i]
		argT := c.checkExpr(arg, sc, param.Type)
		if !argT.Equals(param.Type) {
			c.diags.Error("E206", "TYPE", fmt.Sprintf("Argument %d (`%s`) to `%s` expects `%s`, got `%s`.", i+1, param.Name, fnT.Name, param.Type, argT), arg.GetSpan(), "")
		}
		if param.Mutable {
			root := rootIdentifier(arg)
			if root == nil {
				c.diags.Error("E207", "TYPE", fmt.Sprintf("Mutable parameter `%s` requires a mutable variable.", param.Name), arg.GetSpan(), "")
			} else if v, ok := sc.lookup(root.Name); ok && !v.mutable {
				c.diags.Error("E207", "TYPE", fmt.Sprintf("Cannot pass immutable variable `%s` to `mut` parameter `%s`.", root.Name, param.Name), arg.GetSpan(), "Declare the variable with `let mut`.")
			}
		}
	}
	return fnT.Return
}

func (c *Checker) checkMatch(e *ast.MatchExpr, sc *scope, expected Type) Type {
	subjT := c.checkExpr(e.Subject, sc, nil)
	if IsError(subjT) {
		return ErrT
	}

	if len(e.Arms) == 0 {
		c.diags.Error("E225", "TYPE", "`match` must have at least one arm.", e.Span, "")
		return ErrT
	}

	hasWildcard := false
	covered := make(map[string]bool)
	var resultT Type

	for i := range e.Arms {
		arm := &e.Arms[i]
		if hasWildcard {
			c.diags.Error("E225", "TYPE", "Unreachable `match` arm after a wildcard or catch-all pattern.", arm.Span, "Move the `_` or catch-all arm to the end.")
		}
		armScope := newScope(sc)
		pat := &arm.Pattern

		switch pat.Kind {
		case "wildcard":
			hasWildcard = true
		case "bool":
			if !subjT.Equals(Bool) {
				c.diags.Error("E223", "TYPE", fmt.Sprintf("Bool pattern does not match subject type `%s`.", subjT), pat.Span, "")
			}
			covered[pat.Literal] = true
		case "int":
			if !subjT.Equals(Int) {
				c.diags.Error("E223", "TYPE", fmt.Sprintf("Int pattern does not match subject type `%s`.", subjT), pat.Span, "")
			}
		case "string":
			if !subjT.Equals(String) {
				c.diags.Error("E223", "TYPE", fmt.Sprintf("String pattern does not match subject type `%s`.", subjT), pat.Span, "")
			}
		case "ident":
			// C3 fix: resolve bare identifier against subject Enum's unit variants BEFORE treating as catch-all binding!
			if et, ok := subjT.(*EnumType); ok {
				if payload, exists := et.Variants[pat.Name]; exists {
					pat.Kind = "variant"
					if len(payload) != 0 {
						c.diags.Error("E223", "TYPE", fmt.Sprintf("Variant `%s` expects %d binding(s), got 0.", pat.Name, len(payload)), pat.Span, "")
					}
					covered[pat.Name] = true
					break
				}
			}
			// Bare identifier binds subject (acts as catch-all)
			armScope.vars[pat.Name] = varEntry{typ: subjT, mutable: false}
			hasWildcard = true
		case "variant":
			switch st := subjT.(type) {
			case *OptionType:
				if pat.Name == "Some" {
					if len(pat.Bindings) != 1 {
						c.diags.Error("E223", "TYPE", "`Some` pattern expects 1 binding.", pat.Span, "")
					} else {
						armScope.vars[pat.Bindings[0]] = varEntry{typ: st.Inner, mutable: false}
					}
					covered["Some"] = true
				} else if pat.Name == "None" {
					if len(pat.Bindings) != 0 {
						c.diags.Error("E223", "TYPE", "`None` pattern takes no bindings.", pat.Span, "")
					}
					covered["None"] = true
				} else {
					c.diags.Error("E223", "TYPE", fmt.Sprintf("Unknown `Option` variant `%s`.", pat.Name), pat.Span, "Use `Some(v)` or `None`.")
				}
			case *ResultType:
				if pat.Name == "Ok" {
					if len(pat.Bindings) != 1 {
						c.diags.Error("E223", "TYPE", "`Ok` pattern expects 1 binding.", pat.Span, "")
					} else {
						armScope.vars[pat.Bindings[0]] = varEntry{typ: st.Ok, mutable: false}
					}
					covered["Ok"] = true
				} else if pat.Name == "Err" {
					if len(pat.Bindings) != 1 {
						c.diags.Error("E223", "TYPE", "`Err` pattern expects 1 binding.", pat.Span, "")
					} else {
						armScope.vars[pat.Bindings[0]] = varEntry{typ: st.Err, mutable: false}
					}
					covered["Err"] = true
				} else {
					c.diags.Error("E223", "TYPE", fmt.Sprintf("Unknown `Result` variant `%s`.", pat.Name), pat.Span, "Use `Ok(v)` or `Err(e)`.")
				}
			case *EnumType:
				if pat.TypeName != "" && pat.TypeName != st.Name {
					c.diags.Error("E223", "TYPE", fmt.Sprintf("Pattern enum `%s` does not match subject enum `%s`.", pat.TypeName, st.Name), pat.Span, "")
					break
				}
				payload, ok := st.Variants[pat.Name]
				if !ok {
					c.diags.Error("E223", "TYPE", fmt.Sprintf("Enum `%s` has no variant `%s`.", st.Name, pat.Name), pat.Span, "")
					break
				}
				if len(pat.Bindings) != len(payload) {
					c.diags.Error("E223", "TYPE", fmt.Sprintf("Variant `%s` expects %d binding(s), got %d.", pat.Name, len(payload), len(pat.Bindings)), pat.Span, "")
				} else {
					for i, b := range pat.Bindings {
						armScope.vars[b] = varEntry{typ: payload[i], mutable: false}
					}
				}
				covered[pat.Name] = true
			default:
				c.diags.Error("E223", "TYPE", fmt.Sprintf("Variant pattern `%s` cannot match subject of type `%s`.", pat.Name, subjT), pat.Span, "")
			}
		}

		var armT Type = Void
		if arm.Block != nil {
			c.checkBlock(arm.Block, armScope)
		} else if arm.Body != nil {
			armT = c.checkExpr(arm.Body, armScope, expected)
		}
		if resultT == nil {
			resultT = armT
		} else if !armT.Equals(resultT) {
			c.diags.Error("E224", "TYPE", fmt.Sprintf("Match arm type mismatch: expected `%s`, got `%s`.", resultT, armT), arm.Span, "All match arms must evaluate to the same type.")
		}
	}

	// Exhaustiveness verification
	if !hasWildcard {
		switch st := subjT.(type) {
		case *PrimType:
			switch st.Kind {
			case PrimBool:
				if !covered["true"] || !covered["false"] {
					c.diags.Error("E225", "TYPE", "Non-exhaustive `match` on `Bool`.", e.Span, "Cover both `true` and `false`, or add a `_` arm.")
				}
			case PrimInt, PrimString, PrimFloat:
				c.diags.Error("E225", "TYPE", fmt.Sprintf("Non-exhaustive `match` on `%s`.", st), e.Span, "Add a wildcard `_ => ...` arm.")
			}
		case *OptionType:
			if !covered["Some"] || !covered["None"] {
				c.diags.Error("E225", "TYPE", "Non-exhaustive `match` on `Option`.", e.Span, "Handle both `Some(v)` and `None`.")
			}
		case *ResultType:
			if !covered["Ok"] || !covered["Err"] {
				c.diags.Error("E225", "TYPE", "Non-exhaustive `match` on `Result`.", e.Span, "Handle both `Ok(v)` and `Err(e)`.")
			}
		case *EnumType:
			for _, v := range st.VariantOrder {
				if !covered[v] {
					c.diags.Error("E225", "TYPE", fmt.Sprintf("Non-exhaustive `match` on enum `%s`: missing variant `%s`.", st.Name, v), e.Span, "Handle every variant or add a `_` arm.")
				}
			}
		default:
			c.diags.Error("E225", "TYPE", fmt.Sprintf("Non-exhaustive `match` on `%s`.", subjT), e.Span, "Add a wildcard `_ => ...` arm.")
		}
	}

	if resultT == nil {
		return Void
	}
	return resultT
}

func isNonVoidPrim(t Type) bool {
	p, ok := t.(*PrimType)
	return ok && p.Kind != PrimVoid
}

// The helpers below mirror exactly which type combinations the C11 backend can generate.
// Anything else is rejected here with a clear Kova error instead of failing inside GCC.
func isSupportedListElem(t Type) bool {
	if isNonVoidPrim(t) {
		return true
	}
	switch tt := t.(type) {
	case *StructType, *EnumType:
		return true
	case *ListType:
		return isNonVoidPrim(tt.Elem)
	}
	return false
}

func isSupportedOptionInner(t Type) bool {
	if isNonVoidPrim(t) {
		return true
	}
	switch t.(type) {
	case *StructType, *EnumType:
		return true
	}
	return false
}

func isSupportedResultOk(t Type) bool {
	if isSupportedOptionInner(t) {
		return true
	}
	if mt, ok := t.(*MapType); ok {
		return mt.Key.Equals(String) && mt.Val.Equals(String)
	}
	return false
}
