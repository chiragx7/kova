package perms

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strings"

	"kova/internal/ast"
	"kova/internal/diag"
)

// AuditEntry summarizes the permissions declared by a function.
type AuditEntry struct {
	Function    string
	Permissions []PermSpec
}

// Result holds the verified permission metadata and audit log.
type Result struct {
	FnPerms map[string][]PermSpec
	Audit   []AuditEntry
}

// Verify checks all permission rules across a Kova program against an optional package Manifest.
func Verify(prog *ast.Program, manifest *Manifest, diags *diag.Bag) *Result {
	return VerifyWithDeps(prog, manifest, nil, diags)
}

// VerifyWithDeps verifies permissions across a program that imports other verified packages.
// depFnPerms maps importAlias -> fnName -> []PermSpec.
func VerifyWithDeps(prog *ast.Program, manifest *Manifest, depFnPerms map[string]map[string][]PermSpec, diags *diag.Bag) *Result {
	if diags == nil {
		diags = &diag.Bag{}
	}
	v := &verifier{
		manifest:   manifest,
		diags:      diags,
		fnPerms:    make(map[string][]PermSpec),
		depFnPerms: depFnPerms,
	}
	return v.verifyProgram(prog)
}

type verifier struct {
	manifest   *Manifest
	diags      *diag.Bag
	fnPerms    map[string][]PermSpec
	depFnPerms map[string]map[string][]PermSpec
}

func (v *verifier) verifyProgram(prog *ast.Program) *Result {
	res := &Result{
		FnPerms: v.fnPerms,
	}

	// Pass 1: Validate every function's declared `needs` clauses & check against package manifest ceiling.
	for _, decl := range prog.Decls {
		fn, ok := decl.(*ast.FnDecl)
		if !ok {
			continue
		}
		var specs []PermSpec
		for _, p := range fn.Permissions {
			spec, ok := v.validatePerm(p)
			if !ok {
				continue
			}
			// Enforce package manifest ceiling if present
			if v.manifest != nil && v.manifest.HasCeiling {
				if !Allows(v.manifest.Permissions, spec) {
					pkgName := v.manifest.PackageName
					if pkgName == "" {
						pkgName = prog.File
					}
					v.diags.Error(
						"E402",
						"SECURITY",
						fmt.Sprintf("Permission denied: function `%s` requests `%s`, which exceeds package `%s` manifest permissions.", fn.Name, spec, pkgName),
						p.Span,
						fmt.Sprintf("Allowed permissions for package `%s`: %s", pkgName, formatPermList(v.manifest.Permissions)),
					)
				}
			}
			specs = append(specs, spec)
		}
		v.fnPerms[fn.Name] = specs
		res.Audit = append(res.Audit, AuditEntry{
			Function:    fn.Name,
			Permissions: specs,
		})
	}

	// Pass 2: Verify every function body (tracking local variable scopes to avoid false E404 on shadowed names).
	for _, decl := range prog.Decls {
		fn, ok := decl.(*ast.FnDecl)
		if !ok {
			continue
		}
		granted := v.fnPerms[fn.Name]
		locals := make(map[string]bool)
		for _, p := range fn.Params {
			locals[p.Name] = true
		}
		v.checkBlock(fn.Body, fn.Name, granted, locals)
	}

	return res
}

func (v *verifier) validatePerm(p ast.Permission) (PermSpec, bool) {
	if !KnownPermission(p.Kind) {
		v.diags.Error(
			"E400",
			"SECURITY",
			fmt.Sprintf("Unknown permission `%s`.", p.Kind),
			p.Span,
			"Valid permissions are: console, clock, ffi, env(\"KEY\"), net(\"host\"), fs.read(\"dir\"), fs.write(\"dir\").",
		)
		return PermSpec{}, false
	}
	if RequiresScope(p.Kind) {
		if !p.HasScope {
			v.diags.Error(
				"E400",
				"SECURITY",
				fmt.Sprintf("Permission `%s` requires an explicit scope.", p.Kind),
				p.Span,
				fmt.Sprintf("Example: `needs %s(\"...\")` or `needs %s(*)`.", p.Kind, p.Kind),
			)
			return PermSpec{}, false
		}
		if !p.Wildcard && strings.TrimSpace(p.Scope) == "" {
			v.diags.Error("E400", "SECURITY", fmt.Sprintf("Permission `%s` cannot have an empty scope.", p.Kind), p.Span, "")
			return PermSpec{}, false
		}
		return PermSpec{Kind: p.Kind, Scope: p.Scope, Wildcard: p.Wildcard}, true
	}
	if p.HasScope {
		v.diags.Error("E400", "SECURITY", fmt.Sprintf("Permission `%s` does not take a scope argument.", p.Kind), p.Span, fmt.Sprintf("Write `needs %s` without parentheses.", p.Kind))
		return PermSpec{}, false
	}
	return PermSpec{Kind: p.Kind}, true
}

func copyLocals(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (v *verifier) checkBlock(blk *ast.BlockStmt, fnName string, granted []PermSpec, parentLocals map[string]bool) {
	if blk == nil {
		return
	}
	locals := copyLocals(parentLocals)
	for _, s := range blk.Stmts {
		v.checkStmt(s, fnName, granted, locals)
	}
}

func (v *verifier) checkStmt(stmt ast.Stmt, fnName string, granted []PermSpec, locals map[string]bool) {
	switch s := stmt.(type) {
	case *ast.LetStmt:
		v.checkExpr(s.Value, fnName, granted, locals)
		locals[s.Name] = true
	case *ast.AssignStmt:
		v.checkExpr(s.Target, fnName, granted, locals)
		v.checkExpr(s.Value, fnName, granted, locals)
	case *ast.ReturnStmt:
		v.checkExpr(s.Value, fnName, granted, locals)
	case *ast.IfStmt:
		v.checkExpr(s.Cond, fnName, granted, locals)
		v.checkBlock(s.Then, fnName, granted, locals)
		if s.Else != nil {
			switch e := s.Else.(type) {
			case *ast.BlockStmt:
				v.checkBlock(e, fnName, granted, locals)
			case *ast.IfStmt:
				v.checkStmt(e, fnName, granted, locals)
			}
		}
	case *ast.WhileStmt:
		v.checkExpr(s.Cond, fnName, granted, locals)
		v.checkBlock(s.Body, fnName, granted, locals)
	case *ast.ForStmt:
		v.checkExpr(s.Iter, fnName, granted, locals)
		loopLocals := copyLocals(locals)
		loopLocals[s.Var] = true
		v.checkBlock(s.Body, fnName, granted, loopLocals)
	case *ast.ExprStmt:
		v.checkExpr(s.Expr, fnName, granted, locals)
	case *ast.BlockStmt:
		v.checkBlock(s, fnName, granted, locals)
	}
}

func (v *verifier) checkExpr(expr ast.Expr, fnName string, granted []PermSpec, locals map[string]bool) {
	if expr == nil {
		return
	}
	switch e := expr.(type) {
	case *ast.Ident:
		// M10 fix: local variables/params shadowing a top-level function name are NOT function aliases
		if locals[e.Name] {
			return
		}
		// Prevent aliasing privileged user functions (e.g. `let f = steal_secret; f()`)
		if calleePerms, exists := v.fnPerms[e.Name]; exists && len(calleePerms) > 0 {
			v.diags.Error(
				"E404",
				"SECURITY",
				fmt.Sprintf("Cannot reference privileged function `%s` as a value.", e.Name),
				e.Span,
				"Call privileged functions directly so Kova can statically verify permissions.",
			)
		}
	case *ast.UnaryExpr:
		v.checkExpr(e.Operand, fnName, granted, locals)
	case *ast.BinaryExpr:
		v.checkExpr(e.Left, fnName, granted, locals)
		v.checkExpr(e.Right, fnName, granted, locals)
	case *ast.FieldExpr:
		// Prevent aliasing privileged module members (e.g. `let p = console.println`)
		if mod, ok := e.Object.(*ast.Ident); ok && !locals[mod.Name] {
			if depFns, ok := v.depFnPerms[mod.Name]; ok {
				if reqs, exists := depFns[e.Field]; exists && len(reqs) > 0 {
					v.diags.Error(
						"E404",
						"SECURITY",
						fmt.Sprintf("Cannot reference privileged imported function `%s.%s` as a value.", mod.Name, e.Field),
						e.Span,
						"Call privileged imported functions directly so Kova can statically verify permissions.",
					)
					return
				}
			}
			if isPrivilegedModule(mod.Name) {
				v.diags.Error(
					"E404",
					"SECURITY",
					fmt.Sprintf("Cannot reference privileged operation `%s.%s` as a value.", mod.Name, e.Field),
					e.Span,
					"Call privileged module operations directly so Kova can statically verify permissions.",
				)
				return
			}
		}
		v.checkExpr(e.Object, fnName, granted, locals)
	case *ast.IndexExpr:
		v.checkExpr(e.Object, fnName, granted, locals)
		v.checkExpr(e.Index, fnName, granted, locals)
	case *ast.TryExpr:
		v.checkExpr(e.Expr, fnName, granted, locals)
	case *ast.ListLit:
		for _, el := range e.Elements {
			v.checkExpr(el, fnName, granted, locals)
		}
	case *ast.StructLit:
		for _, f := range e.Fields {
			v.checkExpr(f.Value, fnName, granted, locals)
		}
	case *ast.MatchExpr:
		v.checkExpr(e.Subject, fnName, granted, locals)
		for _, arm := range e.Arms {
			armLocals := copyLocals(locals)
			if arm.Pattern.Kind == "ident" {
				armLocals[arm.Pattern.Name] = true
			}
			for _, b := range arm.Pattern.Bindings {
				armLocals[b] = true
			}
			if arm.Body != nil {
				v.checkExpr(arm.Body, fnName, granted, armLocals)
			}
			if arm.Block != nil {
				v.checkBlock(arm.Block, fnName, granted, armLocals)
			}
		}
	case *ast.CallExpr:
		// Walk every argument first
		for _, arg := range e.Args {
			v.checkExpr(arg, fnName, granted, locals)
		}
		// CRITICAL FIX (Round 2): ALWAYS walk nested callee receivers (e.g. `vault.peek().get("k")`!)
		// Only skip walking the direct bare module/function identifier being called directly,
		// because direct calls are verified by checkCallPermissions below (and must not trigger E404 aliasing).
		switch callee := e.Callee.(type) {
		case *ast.Ident:
			// Direct call `foo(...)` — checked by checkCallPermissions
		case *ast.FieldExpr:
			if id, ok := callee.Object.(*ast.Ident); ok && !locals[id.Name] {
				_, isDep := v.depFnPerms[id.Name]
				if isDep || isPrivilegedModule(id.Name) {
					// Direct module/package call `vault.peek()` or `env.get(...)` — checked by checkCallPermissions
				} else {
					v.checkExpr(callee.Object, fnName, granted, locals)
				}
			} else {
				// Chained call receiver like `vault.peek().get("k")` or `arr[0].method()` — MUST walk!
				v.checkExpr(callee.Object, fnName, granted, locals)
			}
		default:
			v.checkExpr(e.Callee, fnName, granted, locals)
		}
		v.checkCallPermissions(e, fnName, granted)
	}
}

func (v *verifier) checkCallPermissions(call *ast.CallExpr, callerName string, granted []PermSpec) {
	if fe, ok := call.Callee.(*ast.FieldExpr); ok {
		if modIdent, ok := fe.Object.(*ast.Ident); ok {
			// Defense in depth (C1): check imported packages BEFORE built-in module names
			if depFns, ok := v.depFnPerms[modIdent.Name]; ok {
				if reqs, exists := depFns[fe.Field]; exists {
					for _, req := range reqs {
						if !Allows(granted, req) {
							v.diags.Error(
								"E401",
								"SECURITY",
								fmt.Sprintf("Permission denied: `%s` calls `%s.%s`, which requires `%s`.", callerName, modIdent.Name, fe.Field, req),
								call.Span,
								fmt.Sprintf("Add `needs %s` to function `%s` (if trusted).", req, callerName),
							)
						}
					}
				}
				return
			}

			// Built-in privileged module call (console.*, env.*, net.*, fs.*, clock.*)
			switch modIdent.Name {
			case "console":
				req := PermSpec{Kind: "console"}
				v.requirePerm(granted, req, callerName, call.Span)
				return
			case "clock":
				req := PermSpec{Kind: "clock"}
				v.requirePerm(granted, req, callerName, call.Span)
				return
			case "env":
				if len(call.Args) >= 1 {
					if lit, ok := call.Args[0].(*ast.StringLit); ok {
						v.requirePerm(granted, PermSpec{Kind: "env", Scope: lit.Value}, callerName, call.Span)
						return
					}
				}
				v.requireAnyOfKind(granted, "env", callerName, call.Span)
				return
			case "net":
				if len(call.Args) >= 1 {
					if lit, ok := call.Args[0].(*ast.StringLit); ok {
						host, err := ExtractNetHost(lit.Value)
						if err != nil {
							v.diags.Error(
								"E403",
								"SECURITY",
								fmt.Sprintf("Invalid or disallowed network URL %q: %v.", lit.Value, err),
								call.Args[0].GetSpan(),
								"Network calls must use a valid `http://` or `https://` URL with an explicit host.",
							)
							return
						}
						v.requirePerm(granted, PermSpec{Kind: "net", Scope: host}, callerName, call.Span)
						return
					}
				}
				v.requireAnyOfKind(granted, "net", callerName, call.Span)
				return
			case "fs":
				kind := ""
				if fe.Field == "read" {
					kind = "fs.read"
				} else if fe.Field == "write" {
					kind = "fs.write"
				}
				if kind != "" {
					if len(call.Args) >= 1 {
						if lit, ok := call.Args[0].(*ast.StringLit); ok {
							v.requirePerm(granted, PermSpec{Kind: kind, Scope: lit.Value}, callerName, call.Span)
							return
						}
					}
					v.requireAnyOfKind(granted, kind, callerName, call.Span)
					return
				}
			}
		}
	}

	// Case 2: User-defined function call — caller must hold all permissions required by callee
	if calleeIdent, ok := call.Callee.(*ast.Ident); ok {
		if calleePerms, exists := v.fnPerms[calleeIdent.Name]; exists {
			for _, req := range calleePerms {
				if !Allows(granted, req) {
					v.diags.Error(
						"E401",
						"SECURITY",
						fmt.Sprintf("Permission denied: `%s` calls `%s`, which requires `%s`.", callerName, calleeIdent.Name, req),
						call.Span,
						fmt.Sprintf("Add `needs %s` to function `%s` (if trusted).", req, callerName),
					)
				}
			}
		}
	}
}

func (v *verifier) requirePerm(granted []PermSpec, req PermSpec, callerName string, span diag.Span) {
	if !Allows(granted, req) {
		v.diags.Error(
			"E401",
			"SECURITY",
			fmt.Sprintf("Permission denied: `%s` is not allowed in function `%s`.", req, callerName),
			span,
			fmt.Sprintf("Allowed permissions for `%s`: %s. Add `needs %s` if intended.", callerName, formatPermList(granted), req),
		)
	}
}

func (v *verifier) requireAnyOfKind(granted []PermSpec, kind string, callerName string, span diag.Span) {
	for _, g := range granted {
		if g.Kind == kind {
			return
		}
	}
	v.diags.Error(
		"E401",
		"SECURITY",
		fmt.Sprintf("Permission denied: dynamic `%s` call is not allowed in function `%s` without a `%s(...)` permission.", kind, callerName, kind),
		span,
		fmt.Sprintf("Add `needs %s(\"...\")` to function `%s`.", kind, callerName),
	)
}

// Allows returns true if the granted permission set covers the requested permission.
func Allows(granted []PermSpec, req PermSpec) bool {
	for _, g := range granted {
		if g.Kind != req.Kind {
			continue
		}
		if !RequiresScope(req.Kind) {
			return true
		}
		if g.Wildcard {
			return true
		}
		if req.Wildcard {
			// A specific grant never satisfies a wildcard request
			continue
		}
		switch req.Kind {
		case "env":
			if g.Scope == req.Scope {
				return true
			}
		case "net":
			if strings.EqualFold(g.Scope, req.Scope) {
				return true
			}
		case "fs.read", "fs.write":
			if PathWithinScope(g.Scope, req.Scope) {
				return true
			}
		}
	}
	return false
}

// ExtractNetHost safely parses an HTTP/HTTPS URL and returns its exact lowercased hostname.
// Rejects non-HTTP(S) schemes (e.g. file://), empty hosts, and credentials/spoofing traps.
func ExtractNetHost(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("scheme %q is not allowed (only http/https)", u.Scheme)
	}
	if u.User != nil {
		return "", fmt.Errorf("URL userinfo (`user@host`) is disallowed to prevent host spoofing")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("missing hostname")
	}
	return host, nil
}

// PathWithinScope checks whether targetPath stays strictly inside allowedDir after cleaning.
// Prevents path traversal (`../`) and sibling prefix spoofing (`./data_secret` vs `./data`).
func PathWithinScope(allowedDir, targetPath string) bool {
	cleanBase := filepath.Clean(allowedDir)
	cleanTarget := filepath.Clean(targetPath)

	// Reject mismatched absolute vs relative paths cleanly
	if filepath.IsAbs(cleanBase) != filepath.IsAbs(cleanTarget) {
		return false
	}
	rel, err := filepath.Rel(cleanBase, cleanTarget)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

func isPrivilegedModule(name string) bool {
	switch name {
	case "console", "clock", "env", "net", "fs":
		return true
	default:
		return false
	}
}

func formatPermList(perms []PermSpec) string {
	if len(perms) == 0 {
		return "NONE"
	}
	parts := make([]string, len(perms))
	for i, p := range perms {
		parts[i] = p.String()
	}
	return strings.Join(parts, ", ")
}
