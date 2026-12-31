package pkgloader

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"kova/internal/ast"
	"kova/internal/diag"
	"kova/internal/parser"
	"kova/internal/perms"
	"kova/internal/types"
)

// LoadedPkg represents a fully parsed, type-checked, and permission-verified Kova package or root file.
type LoadedPkg struct {
	Name        string            // package name ("" for root app)
	FilePath    string            // source file path
	Source      string            // raw source text (for diagnostics)
	Program     *ast.Program      // parsed AST
	TypeInfo    *types.Info       // resolved type information
	PermResult  *perms.Result     // verified permission info & audit log
	Manifest    *perms.Manifest   // effective manifest applied to this package
	ImportAlias map[string]string // alias -> canonical package name
	PubFns      map[string]bool   // exported `pub fn` names
}

// Bundle is the complete compilation unit: all dependencies in topological order + Root program.
type Bundle struct {
	Packages []*LoadedPkg      // dependencies in topological order (leaves first)
	Root     *LoadedPkg        // root application
	Sources  map[string]string // file path -> source text for formatting diagnostics
}

// Load parses, resolves imports, enforces per-package & host-dependency ceilings,
// type-checks, and permission-verifies a multi-package Kova project.
func Load(entryFile string, explicitManifestPath string, diags *diag.Bag) *Bundle {
	if diags == nil {
		diags = &diag.Bag{}
	}
	l := &loader{
		rootDir: filepath.Dir(entryFile),
		diags:   diags,
		loaded:  make(map[string]*LoadedPkg),
		loading: make(map[string]bool),
		sources: make(map[string]string),
	}
	return l.loadEntry(entryFile, explicitManifestPath)
}

type loader struct {
	rootDir      string
	rootManifest *perms.Manifest
	diags        *diag.Bag
	loaded       map[string]*LoadedPkg
	loading      map[string]bool
	topoOrder    []*LoadedPkg
	sources      map[string]string
}

func (l *loader) loadEntry(entryFile, explicitManifestPath string) *Bundle {
	// Load root manifest if explicitly provided or auto-discovered next to entryFile
	manifestPath := explicitManifestPath
	if manifestPath == "" {
		candidate := filepath.Join(l.rootDir, "kova.toml")
		if _, err := os.Stat(candidate); err == nil {
			manifestPath = candidate
		}
	}
	if manifestPath != "" {
		mBytes, err := os.ReadFile(manifestPath)
		if err != nil {
			l.diags.Error("E300", "MANIFEST", fmt.Sprintf("Failed to read manifest %s: %v.", manifestPath, err), diag.Span{File: manifestPath, Line: 1, Col: 1}, "")
			return nil
		}
		m, err := perms.ParseManifest(string(mBytes))
		if err != nil {
			l.diags.Error("E300", "MANIFEST", fmt.Sprintf("Invalid manifest %s: %v.", manifestPath, err), diag.Span{File: manifestPath, Line: 1, Col: 1}, "")
			return nil
		}
		l.rootManifest = m
	}

	srcBytes, err := os.ReadFile(entryFile)
	if err != nil {
		l.diags.Error("E300", "SYNTAX", fmt.Sprintf("Failed to read %s: %v.", entryFile, err), diag.Span{File: entryFile, Line: 1, Col: 1}, "")
		return nil
	}
	src := string(srcBytes)
	l.sources[entryFile] = src

	prog := parser.Parse(entryFile, src, l.diags)
	if l.diags.HasErrors() {
		return &Bundle{Sources: l.sources}
	}

	rootPkg := l.checkAndVerifyPkg("", entryFile, src, prog, l.rootManifest)
	return &Bundle{
		Packages: l.topoOrder,
		Root:     rootPkg,
		Sources:  l.sources,
	}
}

func (l *loader) loadDependency(pkgName string, importSpan diag.Span) *LoadedPkg {
	if existing, ok := l.loaded[pkgName]; ok {
		return existing
	}
	if l.loading[pkgName] {
		l.diags.Error(
			"E301",
			"IMPORT",
			fmt.Sprintf("Circular package import detected involving `%s`.", pkgName),
			importSpan,
			"Break the import cycle between packages.",
		)
		return nil
	}
	l.loading[pkgName] = true
	defer delete(l.loading, pkgName)

	pkgDir := filepath.Join(l.rootDir, "packages", pkgName)
	srcPath := filepath.Join(pkgDir, "lib.kova")
	if _, err := os.Stat(srcPath); err != nil {
		alt := filepath.Join(pkgDir, pkgName+".kova")
		if _, err2 := os.Stat(alt); err2 == nil {
			srcPath = alt
		} else {
			l.diags.Error(
				"E303",
				"IMPORT",
				fmt.Sprintf("Imported package `%s` not found in `%s`.", pkgName, pkgDir),
				importSpan,
				fmt.Sprintf("Create `%s/lib.kova` (and optionally `%s/kova.toml`).", pkgDir, pkgDir),
			)
			return nil
		}
	}

	srcBytes, err := os.ReadFile(srcPath)
	if err != nil {
		l.diags.Error("E303", "IMPORT", fmt.Sprintf("Failed to read package `%s`: %v.", pkgName, err), importSpan, "")
		return nil
	}
	src := string(srcBytes)
	l.sources[srcPath] = src

	// Zero-Trust default: an imported package WITHOUT a kova.toml has ZERO permissions (PURE).
	pkgManifest := &perms.Manifest{
		PackageName: pkgName,
		HasCeiling:  true,
		Permissions: nil,
	}
	pkgManifestPath := filepath.Join(pkgDir, "kova.toml")
	if mBytes, err := os.ReadFile(pkgManifestPath); err == nil {
		parsed, err := perms.ParseManifest(string(mBytes))
		if err != nil {
			l.diags.Error("E300", "MANIFEST", fmt.Sprintf("Invalid manifest for package `%s`: %v.", pkgName, err), importSpan, "")
			return nil
		}
		if parsed.PackageName == "" {
			parsed.PackageName = pkgName
		}
		// Force HasCeiling=true for all dependencies so missing `permissions` still means PURE
		parsed.HasCeiling = true
		pkgManifest = parsed
	}

	// CRITICAL ZERO-TRUST RULE (C2): Every imported dependency ALWAYS has a host ceiling.
	// If the root kova.toml is missing, has no [dependencies] section, or does not list pkgName,
	// the host ceiling defaults to ZERO permissions (PURE).
	var hostAllowed []perms.PermSpec
	if l.rootManifest != nil && l.rootManifest.HasDependencies {
		if allowed, declared := l.rootManifest.DepCeilings[pkgName]; declared {
			hostAllowed = allowed
		}
	}
	var effective []perms.PermSpec
	for _, req := range pkgManifest.Permissions {
		if !perms.Allows(hostAllowed, req) {
			l.diags.Error(
				"E405",
				"SECURITY",
				fmt.Sprintf("Dependency `%s` manifest requests `%s`, which is denied by host `kova.toml` [dependencies] ceiling.", pkgName, req),
				importSpan,
				fmt.Sprintf("Host allows `%s` permissions: %s", pkgName, formatPerms(hostAllowed)),
			)
		} else {
			effective = append(effective, req)
		}
	}
	// Effective ceiling is strictly the subset allowed by BOTH the package manifest AND the host ceiling
	pkgManifest = &perms.Manifest{
		PackageName: pkgName,
		HasCeiling:  true,
		Permissions: effective,
	}

	prog := parser.Parse(srcPath, src, l.diags)
	if l.diags.HasErrors() {
		return nil
	}

	loaded := l.checkAndVerifyPkg(pkgName, srcPath, src, prog, pkgManifest)
	l.loaded[pkgName] = loaded
	l.topoOrder = append(l.topoOrder, loaded)
	return loaded
}

func (l *loader) checkAndVerifyPkg(pkgName, filePath, src string, prog *ast.Program, manifest *perms.Manifest) *LoadedPkg {
	extraModules := make(map[string]*types.ModuleType)
	depFnPerms := make(map[string]map[string][]perms.PermSpec)
	importAliases := make(map[string]string)

	for _, imp := range prog.Imports {
		depName := strings.Join(imp.Path, "_")
		alias := imp.Alias
		if alias == "" {
			alias = imp.Path[len(imp.Path)-1]
		}
		if isReservedImportName(depName) {
			l.diags.Error("E304", "IMPORT", fmt.Sprintf("Cannot import package using reserved built-in name `%s`.", depName), imp.Span, "Rename the package to avoid shadowing built-in modules.")
			continue
		}
		if isReservedImportName(alias) {
			l.diags.Error("E304", "IMPORT", fmt.Sprintf("Cannot use reserved built-in name `%s` as an import alias.", alias), imp.Span, "Choose a different alias after `as`.")
			continue
		}
		if _, dup := importAliases[alias]; dup {
			l.diags.Error("E302", "IMPORT", fmt.Sprintf("Duplicate import alias `%s`.", alias), imp.Span, "Use `import ... as <unique_alias>`.")
			continue
		}
		importAliases[alias] = depName

		dep := l.loadDependency(depName, imp.Span)
		if dep == nil {
			continue
		}

		// Expose ONLY `pub fn` symbols from the imported package
		members := make(map[string]types.Type)
		fnPerms := make(map[string][]perms.PermSpec)
		for fnName, fnType := range dep.TypeInfo.Functions {
			if dep.PubFns[fnName] {
				members[fnName] = fnType
				fnPerms[fnName] = dep.PermResult.FnPerms[fnName]
			}
		}
		extraModules[alias] = &types.ModuleType{
			Name:    alias,
			Members: members,
		}
		depFnPerms[alias] = fnPerms
	}

	info := types.CheckWithPkg(pkgName, prog, extraModules, l.diags)
	permRes := perms.VerifyWithDeps(prog, manifest, depFnPerms, l.diags)

	pubFns := make(map[string]bool)
	for _, d := range prog.Decls {
		if fn, ok := d.(*ast.FnDecl); ok && fn.Pub {
			pubFns[fn.Name] = true
		}
	}

	return &LoadedPkg{
		Name:        pkgName,
		FilePath:    filePath,
		Source:      src,
		Program:     prog,
		TypeInfo:    info,
		PermResult:  permRes,
		Manifest:    manifest,
		ImportAlias: importAliases,
		PubFns:      pubFns,
	}
}

func isReservedImportName(name string) bool {
	switch name {
	case "console", "clock", "env", "net", "fs", "str", "json", "Map", "List", "Option", "Result":
		return true
	default:
		return false
	}
}

func formatPerms(ps []perms.PermSpec) string {
	if len(ps) == 0 {
		return "NONE"
	}
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return strings.Join(out, ", ")
}
