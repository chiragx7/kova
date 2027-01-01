package codegen

import (
	"fmt"
	"strconv"
	"strings"

	"kova/internal/ast"
	"kova/internal/lexer"
	"kova/internal/perms"
	"kova/internal/pkgloader"
	"kova/internal/types"
)

// GenerateC11 compiles a single type-checked and permission-verified Kova AST into clean,
// sanitizer-safe C11 source code.
func GenerateC11(prog *ast.Program, info *types.Info, permRes *perms.Result) (string, error) {
	bundle := &pkgloader.Bundle{
		Root: &pkgloader.LoadedPkg{
			Name:        "",
			Program:     prog,
			TypeInfo:    info,
			PermResult:  permRes,
			ImportAlias: map[string]string{},
		},
	}
	return GenerateBundleC11(bundle)
}

// GenerateBundleC11 compiles a multi-package Kova Bundle into a single C11 translation unit.
func GenerateBundleC11(bundle *pkgloader.Bundle) (string, error) {
	pkgMap := make(map[string]*pkgloader.LoadedPkg)
	for _, p := range bundle.Packages {
		pkgMap[p.Name] = p
	}
	g := &cgen{
		bundle:  bundle,
		pkgMap:  pkgMap,
		mutVars: make(map[string]bool),
		ptrVars: make(map[string]bool),
	}
	return g.generateBundle()
}

type cgen struct {
	bundle   *pkgloader.Bundle
	pkgMap   map[string]*pkgloader.LoadedPkg
	curPkg   *pkgloader.LoadedPkg
	prog     *ast.Program
	info     *types.Info
	permRes  *perms.Result
	buf      strings.Builder
	indent   int
	tmpCount int
	curFn        *ast.FnDecl
	fnArenaMode  int // 0=none, 1=always rewind on return, 2=rewind on Ok return (Result<Int|Bool, String>)
	mutVars      map[string]bool
	ptrVars      map[string]bool // true for `mut` function parameters (passed as pointers in C)
}

func (g *cgen) setPkg(pkg *pkgloader.LoadedPkg) {
	g.curPkg = pkg
	g.prog = pkg.Program
	g.info = pkg.TypeInfo
	g.permRes = pkg.PermResult
}

func fnSymbol(pkgName, fnName string) string {
	if pkgName == "" {
		return "kova_fn_" + fnName
	}
	return "kova_pkg_" + pkgName + "_fn_" + fnName
}

func structSymbol(pkgName, structName string) string {
	if pkgName == "" {
		return "KovaStruct_" + structName
	}
	return "KovaPkg_" + pkgName + "_Struct_" + structName
}

func enumSymbol(pkgName, enumName string) string {
	if pkgName == "" {
		return "KovaEnum_" + enumName
	}
	return "KovaPkg_" + pkgName + "_Enum_" + enumName
}

func (g *cgen) nextTmp(prefix string) string {
	g.tmpCount++
	return fmt.Sprintf("_kova_%s_%d", prefix, g.tmpCount)
}

func (g *cgen) writeIndent() {
	for i := 0; i < g.indent; i++ {
		g.buf.WriteString("    ")
	}
}

func (g *cgen) line(format string, args ...any) {
	g.writeIndent()
	fmt.Fprintf(&g.buf, format, args...)
	g.buf.WriteByte('\n')
}

func (g *cgen) generateBundle() (string, error) {
	g.emitRuntimeHeader()

	allPkgs := make([]*pkgloader.LoadedPkg, 0, len(g.bundle.Packages)+1)
	allPkgs = append(allPkgs, g.bundle.Packages...)
	allPkgs = append(allPkgs, g.bundle.Root)

	// 1. Emit ALL user types (enums + structs, every package) in one dependency-ordered pass.
	// A type is emitted only after every type it embeds by value (directly, or via Option/Result/List).
	// Each struct block also emits its clone prototype and List wrapper, so `List<Struct>` fields and
	// enum payloads of struct types always see complete definitions.
	type typeNode struct {
		pkg *pkgloader.LoadedPkg
		sd  *ast.StructDecl
		ed  *ast.EnumDecl
	}
	nodes := make(map[string]*typeNode)
	var order []string
	for _, pkg := range allPkgs {
		for _, decl := range pkg.Program.Decls {
			switch d := decl.(type) {
			case *ast.StructDecl:
				key := structSymbol(pkg.Name, d.Name)
				nodes[key] = &typeNode{pkg: pkg, sd: d}
				order = append(order, key)
			case *ast.EnumDecl:
				key := enumSymbol(pkg.Name, d.Name)
				nodes[key] = &typeNode{pkg: pkg, ed: d}
				order = append(order, key)
			}
		}
	}
	state := make(map[string]int) // 0=unvisited, 1=in progress, 2=done
	var visit func(key string) error
	visit = func(key string) error {
		switch state[key] {
		case 2:
			return nil
		case 1:
			return fmt.Errorf("internal error: recursive type cycle through %s reached codegen", key)
		}
		n, ok := nodes[key]
		if !ok {
			return nil
		}
		state[key] = 1
		var embedded []types.Type
		if n.sd != nil {
			st := n.pkg.TypeInfo.Structs[n.sd.Name]
			for _, fname := range st.FieldOrder {
				embedded = append(embedded, st.Fields[fname])
			}
		} else {
			et := n.pkg.TypeInfo.Enums[n.ed.Name]
			for _, vname := range et.VariantOrder {
				embedded = append(embedded, et.Variants[vname]...)
			}
		}
		for _, ft := range embedded {
			for _, dep := range userTypeDeps(ft) {
				if err := visit(dep); err != nil {
					return err
				}
			}
		}
		g.setPkg(n.pkg)
		if n.sd != nil {
			g.emitStructTypedef(n.sd)
		} else {
			g.emitEnumDef(n.ed)
		}
		state[key] = 2
		return nil
	}
	for _, key := range order {
		if err := visit(key); err != nil {
			return "", err
		}
	}

	// 1b. Emit deep-clone function bodies (all prototypes and List wrappers already exist)
	for _, pkg := range allPkgs {
		g.setPkg(pkg)
		for _, decl := range pkg.Program.Decls {
			if sd, ok := decl.(*ast.StructDecl); ok {
				g.emitStructCloneDef(sd)
			}
		}
	}

	// 2. Forward-declare all functions across all packages
	for _, pkg := range allPkgs {
		g.setPkg(pkg)
		for _, decl := range pkg.Program.Decls {
			if fn, ok := decl.(*ast.FnDecl); ok {
				g.emitFnSignature(fn)
				g.buf.WriteString(";\n")
			}
		}
	}
	g.buf.WriteByte('\n')

	// 3. Emit function definitions for all packages
	hasMain := false
	for _, pkg := range allPkgs {
		g.setPkg(pkg)
		for _, decl := range pkg.Program.Decls {
			if fn, ok := decl.(*ast.FnDecl); ok {
				if pkg.Name == "" && fn.Name == "main" {
					hasMain = true
				}
				if err := g.emitFnDef(fn); err != nil {
					return "", err
				}
			}
		}
	}

	// 4. Emit C entry point wrapping kova_fn_main()
	if hasMain {
		g.buf.WriteString("int main(void) {\n")
		g.buf.WriteString("    kova_arena_init();\n")
		g.buf.WriteString("    kova_fuel_init();\n")
		g.buf.WriteString("    kova_fn_main();\n")
		g.buf.WriteString("    kova_arena_free();\n")
		g.buf.WriteString("    return 0;\n")
		g.buf.WriteString("}\n")
	}

	return g.buf.String(), nil
}

func (g *cgen) emitRuntimeHeader() {
	g.buf.WriteString(`/* Generated by Kova Compiler (kovac v0.7.1) — C11 Target */
#define _GNU_SOURCE
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <limits.h>
#include <ctype.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netdb.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#if defined(__linux__)
#include <sys/syscall.h>
#include <linux/openat2.h>
#endif
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>

#if defined(__GNUC__) || defined(__clang__)
#define KOVA_FN static __attribute__((unused))
#else
#define KOVA_FN static
#endif

/* --- Fast Bump-Pointer Slab Arena (8-byte aligned, zero leaks, no GC pauses) --- */
#define KOVA_SLAB_DEFAULT_SIZE (1024u * 1024u) /* 1 MB slabs */

typedef struct KovaSlab {
    struct KovaSlab* next;
    size_t cap;
    size_t used;
    unsigned char data[];
} KovaSlab;

static KovaSlab* _kova_slab_head = NULL;

typedef struct {
    KovaSlab* slab;
    size_t used;
} KovaArenaMark;

static inline void kova_arena_init(void) {
    _kova_slab_head = NULL;
}

static inline KovaArenaMark kova_arena_mark(void) {
    KovaArenaMark m = { _kova_slab_head, _kova_slab_head ? _kova_slab_head->used : 0 };
    return m;
}

static inline void kova_arena_rewind(KovaArenaMark mark) {
    while (_kova_slab_head && _kova_slab_head != mark.slab) {
        KovaSlab* next = _kova_slab_head->next;
        free(_kova_slab_head);
        _kova_slab_head = next;
    }
    if (_kova_slab_head) {
        _kova_slab_head->used = mark.used;
    }
}

static inline void* kova_alloc(size_t size) {
    if (size == 0) size = 1;
    if (size > SIZE_MAX - 7u) {
        fprintf(stderr, "KOVA RUNTIME PANIC: allocation size overflow\n");
        exit(101);
    }
    size_t aligned = (size + 7u) & ~(size_t)7u;

    if (!_kova_slab_head || aligned > _kova_slab_head->cap - _kova_slab_head->used) {
        size_t slab_cap = (aligned > KOVA_SLAB_DEFAULT_SIZE) ? aligned : KOVA_SLAB_DEFAULT_SIZE;
        if (slab_cap > SIZE_MAX - sizeof(KovaSlab)) {
            fprintf(stderr, "KOVA RUNTIME PANIC: out of memory\n");
            exit(101);
        }
        KovaSlab* s = (KovaSlab*)malloc(sizeof(KovaSlab) + slab_cap);
        if (!s) {
            fprintf(stderr, "KOVA RUNTIME PANIC: out of memory\n");
            exit(101);
        }
        s->next = _kova_slab_head;
        s->cap = slab_cap;
        s->used = 0;
        _kova_slab_head = s;
    }

    void* ptr = _kova_slab_head->data + _kova_slab_head->used;
    _kova_slab_head->used += aligned;
    memset(ptr, 0, aligned);
    return ptr;
}

static inline void kova_arena_free(void) {
    KovaSlab* cur = _kova_slab_head;
    while (cur) {
        KovaSlab* next = cur->next;
        free(cur);
        cur = next;
    }
    _kova_slab_head = NULL;
}

/* --- Anti-DoS Deterministic Execution Fuel Guard --- */
static int64_t _kova_fuel = 100000000LL;

static inline void kova_fuel_init(void) {
    const char* env_max = getenv("KOVA_MAX_STEPS");
    if (env_max && env_max[0] != '\0') {
        long long v = atoll(env_max);
        if (v > 0) _kova_fuel = (int64_t)v;
    }
}

static inline void kova_fuel_tick(void) {
    if (--_kova_fuel <= 0) {
		fprintf(stderr, "KOVA RUNTIME PANIC: execution step limit exceeded (anti-DoS fuel guard)\n");
        kova_arena_free();
        exit(105);
    }
}

/* --- Anti-Stack-Overflow Recursion Depth Guard (M9) --- */
static int64_t _kova_call_depth = 0;
#define KOVA_MAX_CALL_DEPTH 1024

static inline void kova_enter_fn(void) {
	kova_fuel_tick();
    if (++_kova_call_depth > KOVA_MAX_CALL_DEPTH) {
        fprintf(stderr, "KOVA RUNTIME PANIC: maximum recursion depth (%d) exceeded\n", KOVA_MAX_CALL_DEPTH);
        kova_arena_free();
        exit(106);
    }
}

static inline void kova_leave_fn(void) {
    if (_kova_call_depth > 0) _kova_call_depth--;
}

/* --- Overflow-Checked Integer Arithmetic --- */
static inline int64_t kova_add_i64(int64_t a, int64_t b) {
    int64_t res = 0;
    if (__builtin_add_overflow(a, b, &res)) {
        fprintf(stderr, "KOVA RUNTIME PANIC: integer addition overflow\n");
        kova_arena_free();
        exit(102);
    }
    return res;
}

static inline int64_t kova_sub_i64(int64_t a, int64_t b) {
    int64_t res = 0;
    if (__builtin_sub_overflow(a, b, &res)) {
        fprintf(stderr, "KOVA RUNTIME PANIC: integer subtraction overflow\n");
        kova_arena_free();
        exit(102);
    }
    return res;
}

static inline int64_t kova_mul_i64(int64_t a, int64_t b) {
    int64_t res = 0;
    if (__builtin_mul_overflow(a, b, &res)) {
        fprintf(stderr, "KOVA RUNTIME PANIC: integer multiplication overflow\n");
        kova_arena_free();
        exit(102);
    }
    return res;
}

static inline int64_t kova_div_i64(int64_t a, int64_t b) {
    if (b == 0) {
        fprintf(stderr, "KOVA RUNTIME PANIC: division by zero\n");
        kova_arena_free();
        exit(103);
    }
    if (a == INT64_MIN && b == -1) {
        fprintf(stderr, "KOVA RUNTIME PANIC: integer division overflow\n");
        kova_arena_free();
        exit(102);
    }
    return a / b;
}

static inline int64_t kova_mod_i64(int64_t a, int64_t b) {
    if (b == 0) {
        fprintf(stderr, "KOVA RUNTIME PANIC: modulo by zero\n");
        kova_arena_free();
        exit(103);
    }
    if (a == INT64_MIN && b == -1) {
        return 0;
    }
    return a % b;
}

/* --- Safe Strings --- */
static inline const char* kova_str_concat(const char* a, const char* b) {
    size_t la = strlen(a);
    size_t lb = strlen(b);
    char* out = (char*)kova_alloc(la + lb + 1);
    memcpy(out, a, la);
    memcpy(out + la, b, lb);
    out[la + lb] = '\0';
    return out;
}

static inline bool kova_str_eq(const char* a, const char* b) {
    return strcmp(a, b) == 0;
}

static inline int64_t kova_str_len(const char* s) {
    return (int64_t)strlen(s);
}

/* --- Bounds-Checked Dynamic Lists (Arena-Backed, Zero Leaks, Zero Buffer Overflows) --- */
#define KOVA_DEFINE_LIST(NAME, ELEM_T) \
typedef struct { \
    ELEM_T* data; \
    int64_t len; \
    int64_t cap; \
} NAME; \
static inline NAME NAME##_new(void) { \
    NAME l = { NULL, 0, 0 }; \
    return l; \
} \
static inline void NAME##_push(NAME* l, ELEM_T val) { \
    if (l->len >= l->cap) { \
        int64_t new_cap = (l->cap == 0) ? 8 : kova_mul_i64(l->cap, 2); \
        ELEM_T* new_data = (ELEM_T*)kova_alloc((size_t)new_cap * sizeof(ELEM_T)); \
        if (l->data && l->len > 0) { \
            memcpy(new_data, l->data, (size_t)l->len * sizeof(ELEM_T)); \
        } \
        l->data = new_data; \
        l->cap = new_cap; \
    } \
    l->data[l->len++] = val; \
} \
static inline ELEM_T NAME##_get(const NAME* l, int64_t idx) { \
    if (idx < 0 || idx >= l->len) { \
        fprintf(stderr, "KOVA RUNTIME PANIC: list index %lld out of bounds (len=%lld)\n", (long long)idx, (long long)l->len); \
        kova_arena_free(); \
        exit(104); \
    } \
    return l->data[idx]; \
} \
static inline ELEM_T* NAME##_at(NAME* l, int64_t idx) { \
    if (idx < 0 || idx >= l->len) { \
        fprintf(stderr, "KOVA RUNTIME PANIC: list index %lld out of bounds (len=%lld)\n", (long long)idx, (long long)l->len); \
        kova_arena_free(); \
        exit(104); \
    } \
    return &l->data[idx]; \
} \
static inline void NAME##_set(NAME* l, int64_t idx, ELEM_T val) { \
    if (idx < 0 || idx >= l->len) { \
        fprintf(stderr, "KOVA RUNTIME PANIC: list index %lld out of bounds (len=%lld)\n", (long long)idx, (long long)l->len); \
        kova_arena_free(); \
        exit(104); \
    } \
    l->data[idx] = val; \
} \
static inline int64_t NAME##_len(const NAME* l) { \
    return l->len; \
} \
static inline NAME NAME##_clone(const NAME* l) { \
    NAME out = { NULL, l->len, l->len }; \
    if (l->len > 0) { \
        out.data = (ELEM_T*)kova_alloc((size_t)l->len * sizeof(ELEM_T)); \
        memcpy(out.data, l->data, (size_t)l->len * sizeof(ELEM_T)); \
    } \
    return out; \
}

#define KOVA_DEFINE_LIST_DEEP(NAME, ELEM_T, ELEM_CLONE) \
typedef struct { \
    ELEM_T* data; \
    int64_t len; \
    int64_t cap; \
} NAME; \
static inline NAME NAME##_new(void) { \
    NAME l = { NULL, 0, 0 }; \
    return l; \
} \
static inline void NAME##_push(NAME* l, ELEM_T val) { \
    if (l->len >= l->cap) { \
        int64_t new_cap = (l->cap == 0) ? 8 : kova_mul_i64(l->cap, 2); \
        ELEM_T* new_data = (ELEM_T*)kova_alloc((size_t)new_cap * sizeof(ELEM_T)); \
        if (l->data && l->len > 0) { \
            memcpy(new_data, l->data, (size_t)l->len * sizeof(ELEM_T)); \
        } \
        l->data = new_data; \
        l->cap = new_cap; \
    } \
    l->data[l->len++] = val; \
} \
static inline ELEM_T NAME##_get(const NAME* l, int64_t idx) { \
    if (idx < 0 || idx >= l->len) { \
        fprintf(stderr, "KOVA RUNTIME PANIC: list index %lld out of bounds (len=%lld)\n", (long long)idx, (long long)l->len); \
        kova_arena_free(); \
        exit(104); \
    } \
    return l->data[idx]; \
} \
static inline ELEM_T* NAME##_at(NAME* l, int64_t idx) { \
    if (idx < 0 || idx >= l->len) { \
        fprintf(stderr, "KOVA RUNTIME PANIC: list index %lld out of bounds (len=%lld)\n", (long long)idx, (long long)l->len); \
        kova_arena_free(); \
        exit(104); \
    } \
    return &l->data[idx]; \
} \
static inline void NAME##_set(NAME* l, int64_t idx, ELEM_T val) { \
    if (idx < 0 || idx >= l->len) { \
        fprintf(stderr, "KOVA RUNTIME PANIC: list index %lld out of bounds (len=%lld)\n", (long long)idx, (long long)l->len); \
        kova_arena_free(); \
        exit(104); \
    } \
    l->data[idx] = val; \
} \
static inline int64_t NAME##_len(const NAME* l) { \
    return l->len; \
} \
static inline NAME NAME##_clone(const NAME* l) { \
    NAME out = { NULL, l->len, l->len }; \
    if (l->len > 0) { \
        out.data = (ELEM_T*)kova_alloc((size_t)l->len * sizeof(ELEM_T)); \
        for (int64_t i = 0; i < l->len; i++) { \
            out.data[i] = ELEM_CLONE(&l->data[i]); \
        } \
    } \
    return out; \
}

KOVA_DEFINE_LIST(KovaListInt, int64_t)
KOVA_DEFINE_LIST(KovaListFloat, double)
KOVA_DEFINE_LIST(KovaListBool, bool)
KOVA_DEFINE_LIST(KovaListStr, const char*)
KOVA_DEFINE_LIST_DEEP(KovaListListInt, KovaListInt, KovaListInt_clone)
KOVA_DEFINE_LIST_DEEP(KovaListListFloat, KovaListFloat, KovaListFloat_clone)
KOVA_DEFINE_LIST_DEEP(KovaListListBool, KovaListBool, KovaListBool_clone)
KOVA_DEFINE_LIST_DEEP(KovaListListStr, KovaListStr, KovaListStr_clone)

/* --- Built-in Option & Result Types --- */
typedef struct { bool is_some; int64_t value; } KovaOptionInt;
typedef struct { bool is_some; double value; } KovaOptionFloat;
typedef struct { bool is_some; bool value; } KovaOptionBool;
typedef struct { bool is_some; const char* value; } KovaOptionStr;
typedef struct { bool is_ok; const char* ok; const char* err; } KovaResultStr;
typedef struct { bool is_ok; bool ok; const char* err; } KovaResultBool;
typedef struct { bool is_ok; int64_t ok; const char* err; } KovaResultInt;
typedef struct { bool is_ok; double ok; const char* err; } KovaResultFloat;

/* --- Arena-Backed Hash Maps (Open Addressing, Value Semantics, Zero Leaks) --- */
static inline uint64_t kova_hash_str(const char* s) {
    uint64_t h = 14695981039346656037ULL;
    for (const unsigned char* p = (const unsigned char*)s; *p; p++) {
        h ^= (uint64_t)(*p);
        h *= 1099511628211ULL;
    }
    return h;
}

static inline uint64_t kova_hash_i64(int64_t x) {
    uint64_t z = (uint64_t)x + 0x9e3779b97f4a7c15ULL;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static inline bool kova_i64_eq(int64_t a, int64_t b) { return a == b; }

#define KOVA_DEFINE_MAP(NAME, KEY_T, VAL_T, OPT_T, HASH_FN, EQ_FN) \
typedef struct { \
    uint8_t state; /* 0=empty, 1=occupied, 2=tombstone */ \
    KEY_T key; \
    VAL_T val; \
} NAME##_Entry; \
typedef struct { \
    NAME##_Entry* entries; \
    int64_t len; \
    int64_t used; \
    int64_t cap; \
} NAME; \
static inline NAME NAME##_new(void) { \
    NAME m = { NULL, 0, 0, 0 }; \
    return m; \
} \
static inline void NAME##_rehash(NAME* m, int64_t new_cap) { \
    NAME##_Entry* next = (NAME##_Entry*)kova_alloc((size_t)new_cap * sizeof(NAME##_Entry)); \
    int64_t mask = new_cap - 1; \
    for (int64_t i = 0; i < m->cap; i++) { \
        if (m->entries[i].state == 1) { \
            int64_t idx = (int64_t)(HASH_FN(m->entries[i].key) & (uint64_t)mask); \
            while (next[idx].state == 1) { \
                idx = (idx + 1) & mask; \
            } \
            next[idx] = m->entries[i]; \
        } \
    } \
    m->entries = next; \
    m->cap = new_cap; \
    m->used = m->len; \
} \
static inline void NAME##_set(NAME* m, KEY_T key, VAL_T val) { \
    if (m->cap == 0) { \
        NAME##_rehash(m, 16); \
    } else if ((m->used + 1) * 10 >= m->cap * 7) { \
        int64_t next_cap = (m->len * 2 < m->cap) ? m->cap : kova_mul_i64(m->cap, 2); \
        NAME##_rehash(m, next_cap); \
    } \
    int64_t mask = m->cap - 1; \
    int64_t idx = (int64_t)(HASH_FN(key) & (uint64_t)mask); \
    int64_t first_tomb = -1; \
    for (;;) { \
        uint8_t st = m->entries[idx].state; \
        if (st == 0) { \
            int64_t target = (first_tomb >= 0) ? first_tomb : idx; \
            if (first_tomb < 0) m->used++; \
            m->entries[target].state = 1; \
            m->entries[target].key = key; \
            m->entries[target].val = val; \
            m->len++; \
            return; \
        } \
        if (st == 1 && EQ_FN(m->entries[idx].key, key)) { \
            m->entries[idx].val = val; \
            return; \
        } \
        if (st == 2 && first_tomb < 0) { \
            first_tomb = idx; \
        } \
        idx = (idx + 1) & mask; \
    } \
} \
static inline OPT_T NAME##_get(const NAME* m, KEY_T key) { \
    if (m->cap == 0 || m->len == 0) { \
        OPT_T none = { false, 0 }; \
        return none; \
    } \
    int64_t mask = m->cap - 1; \
    int64_t idx = (int64_t)(HASH_FN(key) & (uint64_t)mask); \
    for (;;) { \
        uint8_t st = m->entries[idx].state; \
        if (st == 0) { \
            OPT_T none = { false, 0 }; \
            return none; \
        } \
        if (st == 1 && EQ_FN(m->entries[idx].key, key)) { \
            OPT_T some = { true, m->entries[idx].val }; \
            return some; \
        } \
        idx = (idx + 1) & mask; \
    } \
} \
static inline bool NAME##_has(const NAME* m, KEY_T key) { \
    return NAME##_get(m, key).is_some; \
} \
static inline bool NAME##_remove(NAME* m, KEY_T key) { \
    if (m->cap == 0 || m->len == 0) return false; \
    int64_t mask = m->cap - 1; \
    int64_t idx = (int64_t)(HASH_FN(key) & (uint64_t)mask); \
    for (;;) { \
        uint8_t st = m->entries[idx].state; \
        if (st == 0) return false; \
        if (st == 1 && EQ_FN(m->entries[idx].key, key)) { \
            m->entries[idx].state = 2; \
            m->len--; \
            return true; \
        } \
        idx = (idx + 1) & mask; \
    } \
} \
static inline int64_t NAME##_len(const NAME* m) { \
    return m->len; \
} \
static inline NAME NAME##_clone(const NAME* m) { \
    NAME out = NAME##_new(); \
    if (m->cap > 0 && m->len > 0) { \
        out.entries = (NAME##_Entry*)kova_alloc((size_t)m->cap * sizeof(NAME##_Entry)); \
        memcpy(out.entries, m->entries, (size_t)m->cap * sizeof(NAME##_Entry)); \
        out.len = m->len; \
        out.used = m->used; \
        out.cap = m->cap; \
    } \
    return out; \
}

KOVA_DEFINE_MAP(KovaMapStrInt, const char*, int64_t, KovaOptionInt, kova_hash_str, kova_str_eq)
KOVA_DEFINE_MAP(KovaMapStrFloat, const char*, double, KovaOptionFloat, kova_hash_str, kova_str_eq)
KOVA_DEFINE_MAP(KovaMapStrBool, const char*, bool, KovaOptionBool, kova_hash_str, kova_str_eq)
KOVA_DEFINE_MAP(KovaMapStrStr, const char*, const char*, KovaOptionStr, kova_hash_str, kova_str_eq)
KOVA_DEFINE_MAP(KovaMapIntInt, int64_t, int64_t, KovaOptionInt, kova_hash_i64, kova_i64_eq)
KOVA_DEFINE_MAP(KovaMapIntFloat, int64_t, double, KovaOptionFloat, kova_hash_i64, kova_i64_eq)
KOVA_DEFINE_MAP(KovaMapIntBool, int64_t, bool, KovaOptionBool, kova_hash_i64, kova_i64_eq)
KOVA_DEFINE_MAP(KovaMapIntStr, int64_t, const char*, KovaOptionStr, kova_hash_i64, kova_i64_eq)

typedef struct { bool is_ok; KovaMapStrStr ok; const char* err; } KovaResultMapStrStr;

/* --- Pure Standard Library: str --- */
static inline bool kova_std_str_contains(const char* s, const char* sub) {
    return strstr(s, sub) != NULL;
}

static inline bool kova_std_str_starts_with(const char* s, const char* prefix) {
    size_t lp = strlen(prefix);
    size_t ls = strlen(s);
    if (lp > ls) return false;
    return memcmp(s, prefix, lp) == 0;
}

static inline bool kova_std_str_ends_with(const char* s, const char* suffix) {
    size_t lsu = strlen(suffix);
    size_t ls = strlen(s);
    if (lsu > ls) return false;
    return memcmp(s + (ls - lsu), suffix, lsu) == 0;
}

static inline const char* kova_std_str_trim(const char* s) {
    size_t len = strlen(s);
    size_t start = 0;
    while (start < len && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n')) {
        start++;
    }
    size_t end = len;
    while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n')) {
        end--;
    }
    size_t out_len = end - start;
    char* out = (char*)kova_alloc(out_len + 1);
    if (out_len > 0) memcpy(out, s + start, out_len);
    out[out_len] = '\0';
    return out;
}

static inline const char* kova_std_str_to_upper(const char* s) {
    size_t len = strlen(s);
    char* out = (char*)kova_alloc(len + 1);
    for (size_t i = 0; i < len; i++) {
        out[i] = (char)toupper((unsigned char)s[i]);
    }
    out[len] = '\0';
    return out;
}

static inline const char* kova_std_str_to_lower(const char* s) {
    size_t len = strlen(s);
    char* out = (char*)kova_alloc(len + 1);
    for (size_t i = 0; i < len; i++) {
        out[i] = (char)tolower((unsigned char)s[i]);
    }
    out[len] = '\0';
    return out;
}

static inline const char* kova_std_str_from_int(int64_t n) {
    char* buf = (char*)kova_alloc(32);
    snprintf(buf, 32, "%lld", (long long)n);
    return buf;
}

static inline KovaResultInt kova_std_str_to_int(const char* s) {
    if (!s || s[0] == '\0') {
        KovaResultInt r = { false, 0, "invalid integer: empty string" };
        return r;
    }
    if (isspace((unsigned char)s[0])) {
        KovaResultInt r = { false, 0, "invalid integer: unexpected whitespace" };
        return r;
    }
    errno = 0;
    char* end = NULL;
    long long val = strtoll(s, &end, 10);
    if (errno == ERANGE) {
        KovaResultInt r = { false, 0, "invalid integer: 64-bit overflow" };
        return r;
    }
    if (!end || *end != '\0' || end == s) {
        KovaResultInt r = { false, 0, "invalid integer: non-numeric characters" };
        return r;
    }
    KovaResultInt r = { true, (int64_t)val, "" };
    return r;
}

/* --- Pure Standard Library: json --- */
static inline void kova_json_append_buf(char** buf, size_t* len, size_t* cap, const char* data, size_t n) {
    if (*len + n + 1 > *cap) {
        size_t new_cap = (*cap == 0) ? 128 : *cap;
        while (*len + n + 1 > new_cap) new_cap *= 2;
        char* next = (char*)kova_alloc(new_cap);
        if (*buf && *len > 0) memcpy(next, *buf, *len);
        *buf = next;
        *cap = new_cap;
    }
    memcpy(*buf + *len, data, n);
    *len += n;
    (*buf)[*len] = '\0';
}

static inline void kova_json_append_escaped(char** buf, size_t* len, size_t* cap, const char* s) {
    kova_json_append_buf(buf, len, cap, "\"", 1);
    for (const unsigned char* p = (const unsigned char*)s; *p; p++) {
        switch (*p) {
        case '"':  kova_json_append_buf(buf, len, cap, "\\\"", 2); break;
        case '\\': kova_json_append_buf(buf, len, cap, "\\\\", 2); break;
        case '\n': kova_json_append_buf(buf, len, cap, "\\n", 2); break;
        case '\r': kova_json_append_buf(buf, len, cap, "\\r", 2); break;
        case '\t': kova_json_append_buf(buf, len, cap, "\\t", 2); break;
        default:
            if (*p < 0x20) {
                char esc[8];
                int n = snprintf(esc, sizeof(esc), "\\u%04x", (unsigned int)(*p));
                kova_json_append_buf(buf, len, cap, esc, (size_t)n);
            } else {
                char c = (char)(*p);
                kova_json_append_buf(buf, len, cap, &c, 1);
            }
            break;
        }
    }
    kova_json_append_buf(buf, len, cap, "\"", 1);
}

static inline const char* kova_std_json_encode_map(const KovaMapStrStr* m) {
    char* buf = NULL;
    size_t len = 0;
    size_t cap = 0;
    kova_json_append_buf(&buf, &len, &cap, "{", 1);
    bool first = true;
    for (int64_t i = 0; i < m->cap; i++) {
        if (m->entries[i].state == 1) {
            if (!first) kova_json_append_buf(&buf, &len, &cap, ",", 1);
            first = false;
            kova_json_append_escaped(&buf, &len, &cap, m->entries[i].key);
            kova_json_append_buf(&buf, &len, &cap, ":", 1);
            kova_json_append_escaped(&buf, &len, &cap, m->entries[i].val);
        }
    }
    kova_json_append_buf(&buf, &len, &cap, "}", 1);
    return buf;
}

static inline void kova_json_skip_ws(const char* s, size_t* pos) {
    while (s[*pos] == ' ' || s[*pos] == '\t' || s[*pos] == '\r' || s[*pos] == '\n') {
        (*pos)++;
    }
}

static inline bool kova_json_parse_string(const char* s, size_t* pos, const char** out_str, const char** err_out) {
    if (s[*pos] != '"') {
        *err_out = "JSON error: expected string starting with '\"'";
        return false;
    }
    (*pos)++;
    char* buf = NULL;
    size_t len = 0;
    size_t cap = 0;
    while (s[*pos] != '\0') {
        unsigned char c = (unsigned char)s[*pos];
        if (c == '"') {
            (*pos)++;
            if (!buf) {
                buf = (char*)kova_alloc(1);
                buf[0] = '\0';
            }
            *out_str = buf;
            return true;
        }
        if (c < 0x20) {
            *err_out = "JSON error: unescaped control character in string";
            return false;
        }
        if (c == '\\') {
            (*pos)++;
            char esc = s[*pos];
            if (esc == '\0') {
                *err_out = "JSON error: unterminated escape sequence";
                return false;
            }
            (*pos)++;
            char decoded = 0;
            switch (esc) {
            case '"':  decoded = '"'; break;
            case '\\': decoded = '\\'; break;
            case '/':  decoded = '/'; break;
            case 'n':  decoded = '\n'; break;
            case 'r':  decoded = '\r'; break;
            case 't':  decoded = '\t'; break;
            case 'b':  decoded = '\b'; break;
            case 'f':  decoded = '\f'; break;
            default:
                *err_out = "JSON error: unsupported escape sequence";
                return false;
            }
            kova_json_append_buf(&buf, &len, &cap, &decoded, 1);
            continue;
        }
        char ch = (char)c;
        kova_json_append_buf(&buf, &len, &cap, &ch, 1);
        (*pos)++;
    }
    *err_out = "JSON error: unterminated string";
    return false;
}

static inline KovaResultMapStrStr kova_std_json_decode_object(const char* raw) {
    KovaMapStrStr m = KovaMapStrStr_new();
    if (!raw) {
        KovaResultMapStrStr r = { false, m, "JSON error: null input" };
        return r;
    }
    size_t pos = 0;
    kova_json_skip_ws(raw, &pos);
    if (raw[pos] != '{') {
        KovaResultMapStrStr r = { false, m, "JSON error: expected object starting with '{'" };
        return r;
    }
    pos++;
    kova_json_skip_ws(raw, &pos);
    if (raw[pos] == '}') {
        pos++;
        kova_json_skip_ws(raw, &pos);
        if (raw[pos] != '\0') {
            KovaResultMapStrStr r = { false, m, "JSON error: trailing characters after object" };
            return r;
        }
        KovaResultMapStrStr r = { true, m, "" };
        return r;
    }

    for (;;) {
        kova_json_skip_ws(raw, &pos);
        const char* key = NULL;
        const char* err = NULL;
        if (!kova_json_parse_string(raw, &pos, &key, &err)) {
            KovaResultMapStrStr r = { false, m, err };
            return r;
        }
        kova_json_skip_ws(raw, &pos);
        if (raw[pos] != ':') {
            KovaResultMapStrStr r = { false, m, "JSON error: expected ':' after key" };
            return r;
        }
        pos++;
        kova_json_skip_ws(raw, &pos);
        const char* val = NULL;
        if (!kova_json_parse_string(raw, &pos, &val, &err)) {
            KovaResultMapStrStr r = { false, m, err };
            return r;
        }
        if (KovaMapStrStr_has(&m, key)) {
            KovaResultMapStrStr r = { false, m, "JSON error: duplicate key rejected" };
            return r;
        }
        KovaMapStrStr_set(&m, key, val);
        kova_json_skip_ws(raw, &pos);
        if (raw[pos] == ',') {
            pos++;
            continue;
        }
        if (raw[pos] == '}') {
            pos++;
            break;
        }
        KovaResultMapStrStr r = { false, m, "JSON error: expected ',' or '}' in object" };
        return r;
    }

    kova_json_skip_ws(raw, &pos);
    if (raw[pos] != '\0') {
        KovaResultMapStrStr r = { false, m, "JSON error: trailing characters after object" };
        return r;
    }
    KovaResultMapStrStr r = { true, m, "" };
    return r;
}

static inline KovaResultStr kova_std_json_get_string(const char* raw, const char* key) {
    KovaResultMapStrStr parsed = kova_std_json_decode_object(raw);
    if (!parsed.is_ok) {
        KovaResultStr r = { false, "", parsed.err };
        return r;
    }
    KovaOptionStr found = KovaMapStrStr_get(&parsed.ok, key);
    if (!found.is_some) {
        KovaResultStr r = { false, "", "JSON error: key not found" };
        return r;
    }
    KovaResultStr r = { true, found.value, "" };
    return r;
}

/* --- Console & Clock --- */
static inline void kova_console_println(const char* s) { printf("%s\n", s); }
static inline void kova_console_print(const char* s) { printf("%s", s); }
static inline void kova_console_print_int(int64_t n) { printf("%lld\n", (long long)n); }
static inline int64_t kova_clock_now(void) { return (int64_t)time(NULL); }

/* --- Zero-Trust Runtime Permission Guards (Defense in Depth) --- */
static inline KovaResultStr kova_env_get_guarded(const char* key, const char* const* allowed, size_t n_allowed, bool wildcard) {
    bool ok = wildcard;
    for (size_t i = 0; !ok && i < n_allowed; i++) {
        if (strcmp(key, allowed[i]) == 0) ok = true;
    }
    if (!ok) {
        KovaResultStr r = { false, "", "SECURITY VIOLATION: env key not permitted at runtime" };
        return r;
    }
    const char* val = getenv(key);
    if (!val) {
        KovaResultStr r = { false, "", "environment variable not set" };
        return r;
    }
    size_t len = strlen(val);
    char* copy = (char*)kova_alloc(len + 1);
    memcpy(copy, val, len + 1);
    KovaResultStr r = { true, copy, "" };
    return r;
}

static inline bool kova_path_has_traversal(const char* path) {
    if (!path || path[0] == '\0') return true;
    const char* p = path;
    while (*p) {
        if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || p[2] == '\0')) {
            if (p == path || p[-1] == '/') return true;
        }
        p++;
    }
    return false;
}

static inline bool kova_path_allowed(const char* target, const char* const* allowed, size_t n_allowed, bool wildcard) {
    if (kova_path_has_traversal(target)) return false;
    if (wildcard) return true;

    /* Resolve symlinks on target if it exists; otherwise resolve its parent directory
       so creating a new file inside a symlinked subdir cannot escape the sandbox! */
    char resolved_target[PATH_MAX];
    const char* check_target = target;
    bool target_resolved = (realpath(target, resolved_target) != NULL);
    if (target_resolved) {
        check_target = resolved_target;
    } else {
        const char* last_slash = strrchr(target, '/');
        if (last_slash != NULL) {
            size_t dir_len = (last_slash == target) ? 1 : (size_t)(last_slash - target);
            if (dir_len < PATH_MAX) {
                char dir_buf[PATH_MAX];
                memcpy(dir_buf, target, dir_len);
                dir_buf[dir_len] = '\0';
                if (realpath(dir_buf, resolved_target) != NULL) {
                    target_resolved = true;
                    check_target = resolved_target;
                } else {
                    /* Parent directory does not exist or cannot be resolved -> fail closed */
                    return false;
                }
            }
        }
    }

    for (size_t i = 0; i < n_allowed; i++) {
        const char* base = allowed[i];
        char resolved_base[PATH_MAX];
        const char* check_base = base;
        if (target_resolved && realpath(base, resolved_base) != NULL) {
            check_base = resolved_base;
        }
        size_t blen = strlen(check_base);
        while (blen > 1 && check_base[blen - 1] == '/') blen--;
        if (strncmp(check_target, check_base, blen) == 0) {
            if (check_target[blen] == '\0' || check_target[blen] == '/') return true;
        }
    }
    return false;
}

static inline const char* kova_strip_dot_slash(const char* p) {
    while (p[0] == '.' && p[1] == '/') p += 2;
    return p;
}

static inline bool kova_is_proc_or_sys(const char* path) {
    char real_buf[PATH_MAX];
    const char* p = (realpath(path, real_buf) != NULL) ? real_buf : path;
    return (strncmp(p, "/proc", 5) == 0 && (p[5] == '\0' || p[5] == '/')) ||
           (strncmp(p, "/sys", 4) == 0 && (p[4] == '\0' || p[4] == '/'));
}

#if defined(__linux__) && defined(SYS_openat2)
static inline int kova_open_dir_nofollow(const char* path) {
	int anchor_fd;
	const char* relative_path = path;
	if (path[0] == '/') {
		anchor_fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		while (*relative_path == '/') relative_path++;
		if (*relative_path == '\0') relative_path = ".";
	} else {
		anchor_fd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	}
	if (anchor_fd < 0) return -1;

	struct open_how how;
	memset(&how, 0, sizeof(how));
	how.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
	how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS;
	long fd = syscall(SYS_openat2, anchor_fd, relative_path, &how, sizeof(how));
	int saved_errno = errno;
	close(anchor_fd);
	errno = saved_errno;
	return (int)fd;
}
#endif

static inline FILE* kova_open_scoped(const char* target, const char* const* allowed, size_t n_allowed, bool wildcard, bool for_write, const char** err_out) {
    if (kova_path_has_traversal(target)) {
        *err_out = "SECURITY VIOLATION: path traversal (..) blocked";
        return NULL;
    }
    /* M8 fix: block /proc and /sys pseudo-filesystems so /proc/self/environ cannot leak env secrets */
    if (kova_is_proc_or_sys(target)) {
        *err_out = "SECURITY VIOLATION: access to /proc and /sys pseudo-filesystems is blocked";
        return NULL;
    }

    int open_flags = for_write ? (O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NONBLOCK) : (O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (wildcard) {
        int fd = open(target, open_flags, 0644);
        if (fd < 0) {
            *err_out = for_write ? "failed to open file for writing" : "failed to open file for reading";
            return NULL;
        }
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            close(fd);
            *err_out = "fs error: target is not a regular file (directories, FIFOs, and devices are disallowed)";
            return NULL;
        }
        FILE* f = fdopen(fd, for_write ? "wb" : "rb");
        if (!f) { close(fd); *err_out = "failed to wrap file descriptor"; return NULL; }
        return f;
    }

    /* M4 & M5 fix: normalize leading "./" on both target and base, support "." and single-file scopes */
    const char* norm_target = kova_strip_dot_slash(target);
    for (size_t i = 0; i < n_allowed; i++) {
        const char* raw_base = allowed[i];
        const char* norm_base = kova_strip_dot_slash(raw_base);
        size_t blen = strlen(norm_base);
        while (blen > 1 && norm_base[blen - 1] == '/') blen--;

        char dir_open_buf[PATH_MAX];
        const char* rel = NULL;

        if (blen == 1 && norm_base[0] == '.') {
            /* Scope "." allows any relative path without ".." */
            if (norm_target[0] == '/') continue;
            strcpy(dir_open_buf, ".");
            rel = norm_target;
        } else if (strlen(norm_target) == blen && strncmp(norm_target, norm_base, blen) == 0) {
            /* Exact single-file scope match (M4) */
            const char* slash = strrchr(norm_target, '/');
            if (slash) {
                size_t dlen = (slash == norm_target) ? 1 : (size_t)(slash - norm_target);
                if (dlen >= PATH_MAX) continue;
                memcpy(dir_open_buf, norm_target, dlen);
                dir_open_buf[dlen] = '\0';
                rel = slash + 1;
            } else {
                strcpy(dir_open_buf, ".");
                rel = norm_target;
            }
        } else if (strncmp(norm_target, norm_base, blen) == 0 && norm_target[blen] == '/' && norm_target[blen + 1] != '\0') {
            if (blen >= PATH_MAX) continue;
            memcpy(dir_open_buf, norm_base, blen);
            dir_open_buf[blen] = '\0';
            rel = norm_target + blen + 1;
            while (*rel == '/') rel++;
        } else {
            continue;
        }

        if (!rel || *rel == '\0') continue;
        if (kova_is_proc_or_sys(dir_open_buf)) {
            *err_out = "SECURITY VIOLATION: access to /proc and /sys pseudo-filesystems is blocked";
            return NULL;
        }

#if defined(__linux__) && defined(SYS_openat2)
		int dirfd = kova_open_dir_nofollow(dir_open_buf);
        if (dirfd < 0) {
			*err_out = (errno == EXDEV || errno == ELOOP)
				? "SECURITY VIOLATION: kernel blocked symlink or sandbox escape in allowed base directory"
				: "SECURITY VIOLATION: allowed base directory inaccessible";
            return NULL;
        }
        struct open_how how;
        memset(&how, 0, sizeof(how));
        how.flags = (uint64_t)open_flags;
        how.mode = for_write ? 0644 : 0;
        how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS;

        long fd = syscall(SYS_openat2, dirfd, rel, &how, sizeof(how));
        int saved_errno = errno;
        close(dirfd);
        if (fd >= 0) {
            /* M6 & M7 fix: verify opened fd is a regular file (blocks directories & FIFOs) */
            struct stat st;
            if (fstat((int)fd, &st) != 0 || !S_ISREG(st.st_mode)) {
                close((int)fd);
                *err_out = "fs error: target is not a regular file (directories, FIFOs, and devices are disallowed)";
                return NULL;
            }
            FILE* f = fdopen((int)fd, for_write ? "wb" : "rb");
            if (!f) {
                close((int)fd);
                *err_out = "failed to wrap file descriptor";
                return NULL;
            }
            return f;
        }
        if (saved_errno == EXDEV || saved_errno == ELOOP) {
            *err_out = "SECURITY VIOLATION: kernel blocked symlink or sandbox escape (RESOLVE_BENEATH)";
            return NULL;
        }
        if (saved_errno == EISDIR) {
            *err_out = "fs error: target is a directory, not a regular file";
            return NULL;
        }
        *err_out = for_write ? "failed to open file for writing" : "failed to open file for reading";
        return NULL;
#else
		*err_out = "SECURITY VIOLATION: scoped filesystem access requires Linux openat2 support";
		return NULL;
#endif
    }

    *err_out = for_write ? "SECURITY VIOLATION: fs.write path outside allowed scope" : "SECURITY VIOLATION: fs.read path outside allowed scope";
    return NULL;
}

static inline KovaResultStr kova_fs_read_guarded(const char* path, const char* const* allowed, size_t n_allowed, bool wildcard) {
    const char* err_msg = "SECURITY VIOLATION: fs.read path outside allowed scope";
    FILE* f = kova_open_scoped(path, allowed, n_allowed, wildcard, false, &err_msg);
    if (!f) {
        KovaResultStr r = { false, "", err_msg };
        return r;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz < 0) {
        fclose(f);
        KovaResultStr r = { false, "", "failed to read file size" };
        return r;
    }
    fseek(f, 0, SEEK_SET);
    char* buf = (char*)kova_alloc((size_t)sz + 1);
    size_t read_n = fread(buf, 1, (size_t)sz, f);
    buf[read_n] = '\0';
    fclose(f);
    /* H5 fix: reject NUL bytes in text fs.read instead of silently truncating C strings */
    if (memchr(buf, '\0', read_n) != NULL) {
        KovaResultStr r = { false, "", "fs.read error: file contains NUL byte (binary file cannot be read as String)" };
        return r;
    }
    KovaResultStr r = { true, buf, "" };
    return r;
}

static inline KovaResultBool kova_fs_write_guarded(const char* path, const char* data, const char* const* allowed, size_t n_allowed, bool wildcard) {
    const char* err_msg = "SECURITY VIOLATION: fs.write path outside allowed scope";
    FILE* f = kova_open_scoped(path, allowed, n_allowed, wildcard, true, &err_msg);
    if (!f) {
        KovaResultBool r = { false, false, err_msg };
        return r;
    }
    size_t len = strlen(data);
    size_t written = fwrite(data, 1, len, f);
    fclose(f);
    if (written != len) {
        KovaResultBool r = { false, false, "short write" };
        return r;
    }
    KovaResultBool r = { true, true, "" };
    return r;
}

/* --- Zero-Trust Runtime HTTP Client (POSIX TCP, Host-Scoped, No Redirect SSRF, Anti-CRLF) --- */
static inline bool kova_str_eq_ci(const char* a, const char* b) {
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static inline bool kova_url_has_ctrl_or_space(const char* s) {
    for (const unsigned char* p = (const unsigned char*)s; *p; p++) {
        if (*p <= 0x20 || *p == 0x7f) return true;
    }
    return false;
}

static inline bool kova_parse_http_url(
    const char* raw_url,
    bool* is_tls_out,
    char* host_out, size_t host_cap,
    char* port_out, size_t port_cap,
    char* path_out, size_t path_cap,
    const char** err_out
) {
    if (!raw_url || kova_url_has_ctrl_or_space(raw_url)) {
        *err_out = "SECURITY VIOLATION: URL contains whitespace, control characters, or CRLF injection";
        return false;
    }
    const char* auth_start = NULL;
    if (strncasecmp(raw_url, "http://", 7) == 0) {
        *is_tls_out = false;
        auth_start = raw_url + 7;
    } else if (strncasecmp(raw_url, "https://", 8) == 0) {
        *is_tls_out = true;
        auth_start = raw_url + 8;
    } else {
        *err_out = "SECURITY VIOLATION: only http:// and https:// URLs are allowed";
        return false;
    }
    const char* auth_end = auth_start;
    while (*auth_end && *auth_end != '/' && *auth_end != '?' && *auth_end != '#') {
        auth_end++;
    }
    size_t auth_len = (size_t)(auth_end - auth_start);
    if (auth_len == 0) {
        *err_out = "SECURITY VIOLATION: missing hostname in URL";
        return false;
    }
    /* Reject userinfo (@) and backslash (\) to prevent host-spoofing and parser differentials */
    for (size_t i = 0; i < auth_len; i++) {
        if (auth_start[i] == '@') {
            *err_out = "SECURITY VIOLATION: URL userinfo (@) disallowed to prevent host spoofing";
            return false;
        }
        if (auth_start[i] == '\\') {
            *err_out = "SECURITY VIOLATION: backslash disallowed in URL authority";
            return false;
        }
    }

    /* M3 fix: support bracketed IPv6 literals like http://[::1]:8099/path */
    const char* colon = NULL;
    size_t host_len = 0;
    const char* host_start = auth_start;
    if (auth_start[0] == '[') {
        const char* rbr = memchr(auth_start, ']', auth_len);
        if (!rbr) {
            *err_out = "SECURITY VIOLATION: unclosed IPv6 bracket in URL";
            return false;
        }
        host_start = auth_start + 1;
        host_len = (size_t)(rbr - host_start);
        if ((size_t)(rbr - auth_start) + 1 < auth_len) {
            if (rbr[1] != ':') {
                *err_out = "SECURITY VIOLATION: unexpected characters after IPv6 bracket";
                return false;
            }
            colon = rbr + 1;
        }
    } else {
        for (size_t i = 0; i < auth_len; i++) {
            if (auth_start[i] == ':') {
                colon = auth_start + i;
                break;
            }
        }
        host_len = colon ? (size_t)(colon - auth_start) : auth_len;
    }

    if (host_len == 0 || host_len >= host_cap) {
        *err_out = "SECURITY VIOLATION: invalid hostname length";
        return false;
    }
    for (size_t i = 0; i < host_len; i++) {
        host_out[i] = (char)tolower((unsigned char)host_start[i]);
    }
    host_out[host_len] = '\0';

    if (colon) {
        size_t port_len = (size_t)((auth_start + auth_len) - (colon + 1));
        if (port_len == 0 || port_len > 5 || port_len >= port_cap) {
            *err_out = "SECURITY VIOLATION: invalid port in URL";
            return false;
        }
        long port_num = 0;
        for (size_t i = 0; i < port_len; i++) {
            if (!isdigit((unsigned char)colon[1 + i])) {
                *err_out = "SECURITY VIOLATION: non-numeric port in URL";
                return false;
            }
            port_num = port_num * 10 + (colon[1 + i] - '0');
            port_out[i] = colon[1 + i];
        }
        if (port_num < 1 || port_num > 65535) {
            *err_out = "SECURITY VIOLATION: port out of valid range (1..65535)";
            return false;
        }
        port_out[port_len] = '\0';
    } else {
        snprintf(port_out, port_cap, *is_tls_out ? "443" : "80");
    }

    /* Extract path/query while stripping any #fragment */
    const char* frag = strchr(auth_end, '#');
    size_t rest_len = frag ? (size_t)(frag - auth_end) : strlen(auth_end);
    if (rest_len == 0) {
        strcpy(path_out, "/");
    } else if (*auth_end == '?') {
        if (rest_len + 2 >= path_cap) {
            *err_out = "URL path too long";
            return false;
        }
        path_out[0] = '/';
        memcpy(path_out + 1, auth_end, rest_len);
        path_out[rest_len + 1] = '\0';
    } else {
        if (rest_len + 1 >= path_cap) {
            *err_out = "URL path too long";
            return false;
        }
        memcpy(path_out, auth_end, rest_len);
        path_out[rest_len] = '\0';
    }
    return true;
}

static inline bool kova_header_line_matches(const char* headers, size_t hlen, const char* name, const char* value_out_buf, size_t value_cap, char* out_val) {
    (void)value_out_buf;
    size_t nlen = strlen(name);
    size_t pos = 0;
    while (pos < hlen) {
        size_t line_end = pos;
        while (line_end < hlen && headers[line_end] != '\r' && headers[line_end] != '\n') {
            line_end++;
        }
        size_t line_len = line_end - pos;
        if (line_len > nlen && headers[pos + nlen] == ':') {
            bool match = true;
            for (size_t i = 0; i < nlen; i++) {
                if (tolower((unsigned char)headers[pos + i]) != tolower((unsigned char)name[i])) {
                    match = false;
                    break;
                }
            }
            if (match) {
                size_t vstart = pos + nlen + 1;
                while (vstart < line_end && (headers[vstart] == ' ' || headers[vstart] == '\t')) vstart++;
                size_t vend = line_end;
                while (vend > vstart && (headers[vend - 1] == ' ' || headers[vend - 1] == '\t')) vend--;
                size_t vlen = vend - vstart;
                if (out_val && value_cap > 0) {
                    if (vlen >= value_cap) vlen = value_cap - 1;
                    memcpy(out_val, headers + vstart, vlen);
                    out_val[vlen] = '\0';
                }
                return true;
            }
        }
        pos = line_end;
        while (pos < hlen && (headers[pos] == '\r' || headers[pos] == '\n')) pos++;
    }
    return false;
}

static inline const char* kova_decode_chunked(const char* raw, size_t raw_len, bool* ok_out, size_t* decoded_len_out) {
    char* out = (char*)kova_alloc(raw_len + 1);
    size_t out_len = 0;
    size_t pos = 0;
    if (decoded_len_out) *decoded_len_out = 0;
    while (pos < raw_len) {
        size_t line_end = pos;
        while (line_end + 1 < raw_len && !(raw[line_end] == '\r' && raw[line_end + 1] == '\n')) {
            line_end++;
        }
        if (line_end + 1 >= raw_len) {
            *ok_out = false;
            return "";
        }
        size_t chunk_sz = 0;
        bool has_digit = false;
        size_t max_allowed = raw_len - (line_end + 2);
        for (size_t i = pos; i < line_end; i++) {
            char c = raw[i];
            if (c == ';') break;
            size_t digit = 0;
            if (c >= '0' && c <= '9') {
                digit = (size_t)(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                digit = (size_t)(c - 'a' + 10);
            } else if (c >= 'A' && c <= 'F') {
                digit = (size_t)(c - 'A' + 10);
            } else if (c == ' ' || c == '\t') {
                continue;
            } else {
                *ok_out = false;
                return "";
            }
            /* C4 fix: prevent size_t overflow during hex parsing */
            if (chunk_sz > (SIZE_MAX >> 4) || chunk_sz > (max_allowed >> 4) + 1) {
                *ok_out = false;
                return "";
            }
            chunk_sz = (chunk_sz << 4) | digit;
            if (chunk_sz > max_allowed) {
                *ok_out = false;
                return "";
            }
            has_digit = true;
        }
        if (!has_digit) {
            *ok_out = false;
            return "";
        }
        pos = line_end + 2;
        if (chunk_sz == 0) {
            out[out_len] = '\0';
            if (decoded_len_out) *decoded_len_out = out_len;
            *ok_out = true;
            return out;
        }
        /* C4 fix: overflow-free remaining-bytes check + strict CRLF terminator check */
        if (raw_len - pos < 2 || chunk_sz > raw_len - pos - 2) {
            *ok_out = false;
            return "";
        }
        if (raw[pos + chunk_sz] != '\r' || raw[pos + chunk_sz + 1] != '\n') {
            *ok_out = false;
            return "";
        }
        memcpy(out + out_len, raw + pos, chunk_sz);
        out_len += chunk_sz;
        pos += chunk_sz + 2; /* skip trailing \r\n */
    }
    *ok_out = false;
    return "";
}

static inline KovaResultStr kova_net_request_guarded(
    const char* method,
    const char* url,
    const char* body,
    const char* const* allowed,
    size_t n_allowed,
    bool wildcard
) {
    bool is_tls = false;
    char host[256];
    char port[16];
    char path[2048];
    const char* parse_err = "invalid URL";
    if (!kova_parse_http_url(url, &is_tls, host, sizeof(host), port, sizeof(port), path, sizeof(path), &parse_err)) {
        KovaResultStr r = { false, "", parse_err };
        return r;
    }

    /* Enforce host permission BEFORE DNS lookup, TCP socket, or TLS handshake (blocks DNS exfil & SSRF) */
    bool permitted = wildcard;
    for (size_t i = 0; !permitted && i < n_allowed; i++) {
        if (kova_str_eq_ci(host, allowed[i])) {
            permitted = true;
        }
    }
    if (!permitted) {
        KovaResultStr r = { false, "", "SECURITY VIOLATION: net host not permitted at runtime" };
        return r;
    }

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo* res = NULL;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
        KovaResultStr r = { false, "", "network error: DNS lookup failed" };
        return r;
    }

    /* Round 3 fix: enforce a total monotonic request deadline (blocks slow-loris hangs) */
    long total_timeout_sec = 15;
    const char* env_to = getenv("KOVA_NET_TIMEOUT_SEC");
    if (env_to && env_to[0] != '\0') {
        long parsed_to = atol(env_to);
        if (parsed_to > 0 && parsed_to <= 300) {
            total_timeout_sec = parsed_to;
        }
    }
    struct timespec ts_now;
    clock_gettime(CLOCK_MONOTONIC, &ts_now);
    double deadline = (double)ts_now.tv_sec + (double)ts_now.tv_nsec / 1e9 + (double)total_timeout_sec;
    long sock_to_sec = total_timeout_sec < 5 ? total_timeout_sec : 5;

    int fd = -1;
    for (struct addrinfo* p = res; p != NULL; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = { sock_to_sec, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);

    if (fd < 0) {
        KovaResultStr r = { false, "", "network error: connection failed" };
        return r;
    }

    SSL_CTX* ssl_ctx = NULL;
    SSL* ssl = NULL;
    if (is_tls) {
        ssl_ctx = SSL_CTX_new(TLS_client_method());
        if (!ssl_ctx) {
            close(fd);
            KovaResultStr r = { false, "", "TLS error: failed to create SSL_CTX" };
            return r;
        }
        SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_2_VERSION);
        SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER, NULL);
        const char* ca_file = getenv("KOVA_TLS_CA_FILE");
        if (ca_file && ca_file[0] != '\0') {
            if (SSL_CTX_load_verify_locations(ssl_ctx, ca_file, NULL) != 1) {
                SSL_CTX_free(ssl_ctx);
                close(fd);
                KovaResultStr r = { false, "", "TLS error: failed to load CA bundle" };
                return r;
            }
        } else {
            SSL_CTX_set_default_verify_paths(ssl_ctx);
        }

        ssl = SSL_new(ssl_ctx);
        if (!ssl) {
            SSL_CTX_free(ssl_ctx);
            close(fd);
            KovaResultStr r = { false, "", "TLS error: failed to create SSL handle" };
            return r;
        }
        SSL_set_fd(ssl, fd);
        SSL_set_tlsext_host_name(ssl, host);

        /* Enforce strict peer certificate IP or hostname matching */
        X509_VERIFY_PARAM* vparam = SSL_get0_param(ssl);
        if (X509_VERIFY_PARAM_set1_ip_asc(vparam, host) != 1) {
            if (X509_VERIFY_PARAM_set1_host(vparam, host, strlen(host)) != 1) {
                SSL_free(ssl);
                SSL_CTX_free(ssl_ctx);
                close(fd);
                KovaResultStr r = { false, "", "TLS error: failed to configure hostname verification" };
                return r;
            }
        }

        if (SSL_connect(ssl) != 1) {
            SSL_free(ssl);
            SSL_CTX_free(ssl_ctx);
            close(fd);
            KovaResultStr r = { false, "", "TLS error: handshake or certificate verification failed" };
            return r;
        }
    }

    size_t body_len = body ? strlen(body) : 0;
    size_t req_cap = strlen(method) + strlen(path) + strlen(host) + strlen(port) + body_len + 256;
    char* req = (char*)kova_alloc(req_cap);
    int req_len = 0;
    if (body && body_len > 0) {
        req_len = snprintf(
            req, req_cap,
            "%s %s HTTP/1.1\r\nHost: %s:%s\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\n\r\n%s",
            method, path, host, port, body_len, body
        );
    } else {
        req_len = snprintf(
            req, req_cap,
            "%s %s HTTP/1.1\r\nHost: %s:%s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            method, path, host, port
        );
    }

    ssize_t sent_total = 0;
    while (sent_total < (ssize_t)req_len) {
        clock_gettime(CLOCK_MONOTONIC, &ts_now);
        if ((double)ts_now.tv_sec + (double)ts_now.tv_nsec / 1e9 >= deadline) {
            if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); SSL_CTX_free(ssl_ctx); }
            close(fd);
            KovaResultStr r = { false, "", "network error: total request timeout exceeded" };
            return r;
        }
        ssize_t n = is_tls
            ? (ssize_t)SSL_write(ssl, req + sent_total, (int)((ssize_t)req_len - sent_total))
            : send(fd, req + sent_total, (size_t)((ssize_t)req_len - sent_total), 0);
        if (n <= 0) {
            if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); SSL_CTX_free(ssl_ctx); }
            close(fd);
            KovaResultStr r = { false, "", "network error: send failed" };
            return r;
        }
        sent_total += n;
    }

    /* Read response with 4MB safety cap (prevents OOM DoS) and total deadline */
    const size_t max_resp = 4 * 1024 * 1024;
    size_t cap = 4096;
    size_t len = 0;
    char* buf = (char*)kova_alloc(cap);
    for (;;) {
        clock_gettime(CLOCK_MONOTONIC, &ts_now);
        if ((double)ts_now.tv_sec + (double)ts_now.tv_nsec / 1e9 >= deadline) {
            if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); SSL_CTX_free(ssl_ctx); }
            close(fd);
            KovaResultStr r = { false, "", "network error: total request timeout exceeded" };
            return r;
        }
        if (len + 1024 >= cap) {
            if (cap * 2 > max_resp) {
                if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); SSL_CTX_free(ssl_ctx); }
                close(fd);
                KovaResultStr r = { false, "", "network error: response exceeded 4MB safety limit" };
                return r;
            }
            size_t new_cap = cap * 2;
            char* next_buf = (char*)kova_alloc(new_cap);
            memcpy(next_buf, buf, len);
            buf = next_buf;
            cap = new_cap;
        }
        ssize_t n = is_tls
            ? (ssize_t)SSL_read(ssl, buf + len, (int)(cap - len - 1))
            : recv(fd, buf + len, cap - len - 1, 0);
        if (n < 0) {
            if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); SSL_CTX_free(ssl_ctx); }
            close(fd);
            KovaResultStr r = { false, "", "network error: read failed or timed out" };
            return r;
        }
        if (n == 0) break;
        len += (size_t)n;
    }
    buf[len] = '\0';
    if (ssl) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
        SSL_CTX_free(ssl_ctx);
    }
    close(fd);

    /* Separate HTTP headers from body (no automatic redirect following -> blocks redirect SSRF) */
    char* sep = strstr(buf, "\r\n\r\n");
    if (!sep) {
        KovaResultStr r = { false, "", "network error: malformed HTTP response" };
        return r;
    }
    size_t hdr_len = (size_t)(sep - buf);

    /* Parse HTTP status code (e.g. HTTP/1.1 200 OK) */
    int status_code = 0;
    const char* sp = strchr(buf, ' ');
    if (sp && (size_t)(sp - buf) < hdr_len) {
        status_code = atoi(sp + 1);
    }
    if (status_code >= 300 && status_code < 400) {
        KovaResultStr r = { false, "", "SECURITY VIOLATION: HTTP redirect blocked (auto-follow disabled to prevent SSRF)" };
        return r;
    }
    if (status_code < 200 || status_code >= 300) {
        char* err_msg = (char*)kova_alloc(64);
        snprintf(err_msg, 64, "HTTP error: status %d", status_code);
        KovaResultStr r = { false, "", err_msg };
        return r;
    }

    const char* resp_body = sep + 4;
    size_t resp_body_len = len - (size_t)(resp_body - buf);

    /* M2 fix: match Transfer-Encoding header strictly by header name at line start */
    char te_val[128];
    if (kova_header_line_matches(buf, hdr_len, "transfer-encoding", NULL, sizeof(te_val), te_val)) {
        bool is_chunked = false;
        for (size_t i = 0; te_val[i]; i++) {
            if (tolower((unsigned char)te_val[i]) == 'c' &&
                strncasecmp(te_val + i, "chunked", 7) == 0) {
                is_chunked = true;
                break;
            }
        }
        if (is_chunked) {
            bool dec_ok = false;
            size_t decoded_len = 0;
            const char* decoded = kova_decode_chunked(resp_body, resp_body_len, &dec_ok, &decoded_len);
            if (!dec_ok) {
                KovaResultStr r = { false, "", "network error: malformed chunked HTTP body" };
                return r;
            }
            if (memchr(decoded, '\0', decoded_len) != NULL) {
                KovaResultStr r = { false, "", "network error: response body contains NUL byte (binary response cannot be read as String)" };
                return r;
            }
            KovaResultStr r = { true, decoded, "" };
            return r;
        }
    }

    /* M1 fix: verify Content-Length to reject truncated HTTP responses */
    char cl_val[64];
    if (kova_header_line_matches(buf, hdr_len, "content-length", NULL, sizeof(cl_val), cl_val)) {
        errno = 0;
        char* end = NULL;
        long long expected_len = strtoll(cl_val, &end, 10);
        if (errno == ERANGE || !end || *end != '\0' || expected_len < 0) {
            KovaResultStr r = { false, "", "network error: invalid Content-Length header" };
            return r;
        }
        if (resp_body_len < (size_t)expected_len) {
            KovaResultStr r = { false, "", "network error: truncated HTTP response (shorter than Content-Length)" };
            return r;
        }
    }

    /* Round 3 fix: reject NUL bytes in HTTP response body instead of silently truncating */
    if (memchr(resp_body, '\0', resp_body_len) != NULL) {
        KovaResultStr r = { false, "", "network error: response body contains NUL byte (binary response cannot be read as String)" };
        return r;
    }

    KovaResultStr r = { true, resp_body, "" };
    return r;
}

`)
}

func (g *cgen) cType(t types.Type) string {
	switch tt := t.(type) {
	case *types.PrimType:
		switch tt.Kind {
		case types.PrimInt:
			return "int64_t"
		case types.PrimFloat:
			return "double"
		case types.PrimBool:
			return "bool"
		case types.PrimString:
			return "const char*"
		case types.PrimVoid:
			return "void"
		}
	case *types.StructType:
		return structSymbol(tt.Pkg, tt.Name)
	case *types.EnumType:
		return enumSymbol(tt.Pkg, tt.Name)
	case *types.ListType:
		return g.listTypeName(tt.Elem)
	case *types.MapType:
		return g.mapTypeName(tt)
	case *types.OptionType:
		if tt.Inner.Equals(types.Int) {
			return "KovaOptionInt"
		}
		if tt.Inner.Equals(types.Float) {
			return "KovaOptionFloat"
		}
		if tt.Inner.Equals(types.Bool) {
			return "KovaOptionBool"
		}
		if st, ok := tt.Inner.(*types.StructType); ok {
			return "KovaOption_" + structSymbol(st.Pkg, st.Name)
		}
		if et, ok := tt.Inner.(*types.EnumType); ok {
			return "KovaOption_" + enumSymbol(et.Pkg, et.Name)
		}
		return "KovaOptionStr"
	case *types.ResultType:
		if tt.Ok.Equals(types.Bool) {
			return "KovaResultBool"
		}
		if tt.Ok.Equals(types.Int) {
			return "KovaResultInt"
		}
		if tt.Ok.Equals(types.Float) {
			return "KovaResultFloat"
		}
		if st, ok := tt.Ok.(*types.StructType); ok {
			return "KovaResult_" + structSymbol(st.Pkg, st.Name)
		}
		if et, ok := tt.Ok.(*types.EnumType); ok {
			return "KovaResult_" + enumSymbol(et.Pkg, et.Name)
		}
		if _, ok := tt.Ok.(*types.MapType); ok {
			return "KovaResultMapStrStr"
		}
		return "KovaResultStr"
	}
	return "int64_t"
}

func (g *cgen) listTypeName(elem types.Type) string {
	switch t := elem.(type) {
	case *types.PrimType:
		switch t.Kind {
		case types.PrimInt:
			return "KovaListInt"
		case types.PrimFloat:
			return "KovaListFloat"
		case types.PrimBool:
			return "KovaListBool"
		case types.PrimString:
			return "KovaListStr"
		}
	case *types.StructType:
		return "KovaList_" + structSymbol(t.Pkg, t.Name)
	case *types.EnumType:
		return "KovaList_" + enumSymbol(t.Pkg, t.Name)
	case *types.ListType:
		if t.Elem.Equals(types.String) {
			return "KovaListListStr"
		}
		if t.Elem.Equals(types.Float) {
			return "KovaListListFloat"
		}
		if t.Elem.Equals(types.Bool) {
			return "KovaListListBool"
		}
		return "KovaListListInt"
	}
	return "KovaListInt"
}

func topoSortStructs(decls []*ast.StructDecl, info *types.Info) []*ast.StructDecl {
	byName := make(map[string]*ast.StructDecl, len(decls))
	for _, d := range decls {
		byName[d.Name] = d
	}
	visited := make(map[string]bool)
	var out []*ast.StructDecl
	var visit func(name string)
	visit = func(name string) {
		if visited[name] {
			return
		}
		visited[name] = true
		if st, ok := info.Structs[name]; ok {
			for _, fname := range st.FieldOrder {
				if ft, ok := st.Fields[fname].(*types.StructType); ok {
					if _, exists := byName[ft.Name]; exists {
						visit(ft.Name)
					}
				}
			}
		}
		if d, ok := byName[name]; ok {
			out = append(out, d)
		}
	}
	for _, d := range decls {
		visit(d.Name)
	}
	return out
}

func (g *cgen) mapTypeName(mt *types.MapType) string {
	prefix := "KovaMapInt"
	if mt.Key.Equals(types.String) {
		prefix = "KovaMapStr"
	}
	if mt.Val.Equals(types.String) {
		return prefix + "Str"
	}
	if mt.Val.Equals(types.Float) {
		return prefix + "Float"
	}
	if mt.Val.Equals(types.Bool) {
		return prefix + "Bool"
	}
	return prefix + "Int"
}

func (g *cgen) emitEnumDef(ed *ast.EnumDecl) {
	et := g.info.Enums[ed.Name]
	sym := enumSymbol(g.curPkg.Name, ed.Name)

	fmt.Fprintf(&g.buf, "typedef enum {\n")
	for i, vname := range et.VariantOrder {
		fmt.Fprintf(&g.buf, "    %s_TAG_%s = %d,\n", sym, vname, i)
	}
	fmt.Fprintf(&g.buf, "} %s_Tag;\n\n", sym)

	hasPayloads := false
	for _, vname := range et.VariantOrder {
		if len(et.Variants[vname]) > 0 {
			hasPayloads = true
			break
		}
	}

	fmt.Fprintf(&g.buf, "typedef struct {\n")
	fmt.Fprintf(&g.buf, "    %s_Tag tag;\n", sym)
	if hasPayloads {
		fmt.Fprintf(&g.buf, "    union {\n")
		for _, vname := range et.VariantOrder {
			fields := et.Variants[vname]
			if len(fields) == 0 {
				continue
			}
			fmt.Fprintf(&g.buf, "        struct {\n")
			for fi, ft := range fields {
				fmt.Fprintf(&g.buf, "            %s f%d;\n", g.cType(ft), fi)
			}
			fmt.Fprintf(&g.buf, "        } v_%s;\n", vname)
		}
		fmt.Fprintf(&g.buf, "    } data;\n")
	}
	fmt.Fprintf(&g.buf, "} %s;\n", sym)
	fmt.Fprintf(&g.buf, "typedef struct { bool is_some; %s value; } KovaOption_%s;\n", sym, sym)
	fmt.Fprintf(&g.buf, "typedef struct { bool is_ok; %s ok; const char* err; } KovaResult_%s;\n", sym, sym)
	fmt.Fprintf(&g.buf, "KOVA_DEFINE_LIST(KovaList_%s, %s)\n\n", sym, sym)
}

func (g *cgen) emitStructTypedef(sd *ast.StructDecl) {
	st := g.info.Structs[sd.Name]
	sym := structSymbol(st.Pkg, sd.Name)
	g.buf.WriteString("typedef struct {\n")
	for _, fname := range st.FieldOrder {
		fmt.Fprintf(&g.buf, "    %s kf_%s;\n", g.cType(st.Fields[fname]), fname)
	}
	fmt.Fprintf(&g.buf, "} %s;\n", sym)
	fmt.Fprintf(&g.buf, "typedef struct { bool is_some; %s value; } KovaOption_%s;\n", sym, sym)
	fmt.Fprintf(&g.buf, "typedef struct { bool is_ok; %s ok; const char* err; } KovaResult_%s;\n", sym, sym)
	fmt.Fprintf(&g.buf, "static inline %s %s_clone(const %s* s);\n", sym, sym, sym)
	fmt.Fprintf(&g.buf, "KOVA_DEFINE_LIST_DEEP(KovaList_%s, %s, %s_clone)\n\n", sym, sym, sym)
}

func (g *cgen) emitStructCloneDef(sd *ast.StructDecl) {
	st := g.info.Structs[sd.Name]
	sym := structSymbol(st.Pkg, sd.Name)
	fmt.Fprintf(&g.buf, "static inline %s %s_clone(const %s* s) {\n", sym, sym, sym)
	fmt.Fprintf(&g.buf, "    %s out = *s;\n", sym)
	for _, fname := range st.FieldOrder {
		ft := st.Fields[fname]
		switch t := ft.(type) {
		case *types.ListType:
			fmt.Fprintf(&g.buf, "    out.kf_%s = %s_clone(&s->kf_%s);\n", fname, g.listTypeName(t.Elem), fname)
		case *types.MapType:
			fmt.Fprintf(&g.buf, "    out.kf_%s = %s_clone(&s->kf_%s);\n", fname, g.mapTypeName(t), fname)
		case *types.StructType:
			fsym := structSymbol(t.Pkg, t.Name)
			fmt.Fprintf(&g.buf, "    out.kf_%s = %s_clone(&s->kf_%s);\n", fname, fsym, fname)
		}
	}
	fmt.Fprintf(&g.buf, "    return out;\n}\n\n")
}

// userTypeDeps returns the C symbols of user structs/enums that must be fully defined before a
// field or payload of type t can be declared (by-value embedding, including inside Option/Result/List).
func userTypeDeps(t types.Type) []string {
	switch tt := t.(type) {
	case *types.StructType:
		return []string{structSymbol(tt.Pkg, tt.Name)}
	case *types.EnumType:
		return []string{enumSymbol(tt.Pkg, tt.Name)}
	case *types.OptionType:
		return userTypeDeps(tt.Inner)
	case *types.ResultType:
		return append(userTypeDeps(tt.Ok), userTypeDeps(tt.Err)...)
	case *types.ListType:
		return userTypeDeps(tt.Elem)
	}
	return nil
}

func (g *cgen) emitFnSignature(fn *ast.FnDecl) {
	sig := g.info.Functions[fn.Name]
	fmt.Fprintf(&g.buf, "KOVA_FN %s %s(", g.cType(sig.Return), fnSymbol(g.curPkg.Name, fn.Name))
	if len(sig.Params) == 0 {
		g.buf.WriteString("void")
	} else {
		for i, p := range sig.Params {
			if i > 0 {
				g.buf.WriteString(", ")
			}
			ct := g.cType(p.Type)
			if p.Mutable {
				fmt.Fprintf(&g.buf, "%s* kv_%s", ct, p.Name)
			} else {
				fmt.Fprintf(&g.buf, "%s kv_%s", ct, p.Name)
			}
		}
	}
	g.buf.WriteByte(')')
}

func isPureStackPrimitive(t types.Type) bool {
	if p, ok := t.(*types.PrimType); ok {
		return p.Kind == types.PrimVoid || p.Kind == types.PrimInt || p.Kind == types.PrimFloat || p.Kind == types.PrimBool
	}
	if o, ok := t.(*types.OptionType); ok {
		if p, ok := o.Inner.(*types.PrimType); ok {
			return p.Kind == types.PrimInt || p.Kind == types.PrimFloat || p.Kind == types.PrimBool
		}
	}
	return false
}

func (g *cgen) computeFnArenaMode(fn *ast.FnDecl) int {
	if g.curPkg.Name == "" && fn.Name == "main" {
		return 0
	}
	sig := g.info.Functions[fn.Name]
	if sig == nil {
		return 0
	}
	// If any `mut` parameter could receive an arena-allocated pointer, never rewind
	for _, p := range sig.Params {
		if p.Mutable && !isPureStackPrimitive(p.Type) {
			return 0
		}
	}
	if isPureStackPrimitive(sig.Return) {
		return 1
	}
	if rt, ok := sig.Return.(*types.ResultType); ok {
		if isPureStackPrimitive(rt.Ok) {
			return 2
		}
	}
	return 0
}

func (g *cgen) emitFnDef(fn *ast.FnDecl) error {
	g.curFn = fn
	g.fnArenaMode = g.computeFnArenaMode(fn)
	g.ptrVars = make(map[string]bool)
	for _, p := range fn.Params {
		if p.Mutable {
			g.ptrVars[p.Name] = true
		}
	}

	g.emitFnSignature(fn)
	g.buf.WriteString(" {\n")
	g.indent++
	g.line("kova_enter_fn();")
	if g.fnArenaMode != 0 {
		g.line("KovaArenaMark _kova_fn_mark = kova_arena_mark();")
	}
	for _, stmt := range fn.Body.Stmts {
		if err := g.emitStmt(stmt); err != nil {
			return err
		}
	}
	if g.info.Functions[fn.Name].Return.Equals(types.Void) {
		if g.fnArenaMode == 1 {
			g.line("kova_arena_rewind(_kova_fn_mark);")
		}
		g.line("kova_leave_fn();")
	}
	g.indent--
	g.buf.WriteString("}\n\n")
	return nil
}

func (g *cgen) emitStmt(stmt ast.Stmt) error {
	switch s := stmt.(type) {
	case *ast.LetStmt:
		if s.Name == "_" {
			valExpr, err := g.emitExpr(s.Value)
			if err != nil {
				return err
			}
			g.line("(void)(%s);", valExpr)
			return nil
		}
		// H3 + Round 3 fix: evaluate RHS (deep-cloned for List/Struct/Map) into a temp BEFORE declaring kv_<name>
		valExpr, err := g.emitOwnedValue(s.Value)
		if err != nil {
			return err
		}
		vt := g.info.ExprTypes[s.Value]
		ct := g.cType(vt)
		valTmp := g.nextTmp("let")
		g.line("%s %s = %s;", ct, valTmp, valExpr)
		g.line("%s kv_%s = %s;", ct, s.Name, valTmp)
		return nil

	case *ast.AssignStmt:
		indexTemps := make(map[*ast.IndexExpr]string)
		if err := g.emitLValueIndexTemps(s.Target, indexTemps); err != nil {
			return err
		}
		tt := g.info.ExprTypes[s.Target]
		lvPtrExpr, err := g.emitLValuePtrWithIndexes(s.Target, indexTemps)
		if err != nil {
			return err
		}
		lvPtr := g.nextTmp("lv")
		g.line("%s* %s = %s;", g.cType(tt), lvPtr, lvPtrExpr)
		g.line("(void)%s;", lvPtr)
		var oldVal string
		if s.Op != lexer.ASSIGN {
			oldVal = g.nextTmp("old")
			g.line("%s %s = *%s;", g.cType(tt), oldVal, lvPtr)
		}
		var valExpr string
		if s.Op == lexer.ASSIGN {
			valExpr, err = g.emitOwnedValue(s.Value)
		} else {
			valExpr, err = g.emitExpr(s.Value)
		}
		if err != nil {
			return err
		}
		val := g.nextTmp("rhs")
		g.line("%s %s = %s;", g.cType(tt), val, valExpr)
		if len(indexTemps) > 0 {
			lvPtrExpr, err = g.emitLValuePtrWithIndexes(s.Target, indexTemps)
			if err != nil {
				return err
			}
			lvPtr = g.nextTmp("lv")
			g.line("%s* %s = %s;", g.cType(tt), lvPtr, lvPtrExpr)
		}
		target := "(*" + lvPtr + ")"
		switch s.Op {
		case lexer.ASSIGN:
			g.line("%s = %s;", target, val)
		case lexer.PLUS_EQ:
			if tt.Equals(types.Int) {
				g.line("%s = kova_add_i64(%s, %s);", target, oldVal, val)
			} else {
				g.line("%s = %s + %s;", target, oldVal, val)
			}
		case lexer.MINUS_EQ:
			if tt.Equals(types.Int) {
				g.line("%s = kova_sub_i64(%s, %s);", target, oldVal, val)
			} else {
				g.line("%s = %s - %s;", target, oldVal, val)
			}
		case lexer.STAR_EQ:
			if tt.Equals(types.Int) {
				g.line("%s = kova_mul_i64(%s, %s);", target, oldVal, val)
			} else {
				g.line("%s = %s * %s;", target, oldVal, val)
			}
		case lexer.SLASH_EQ:
			if tt.Equals(types.Int) {
				g.line("%s = kova_div_i64(%s, %s);", target, oldVal, val)
			} else {
				g.line("%s = %s / %s;", target, oldVal, val)
			}
		}
		return nil

	case *ast.ReturnStmt:
		if s.Value == nil {
			if g.fnArenaMode == 1 {
				g.line("kova_arena_rewind(_kova_fn_mark);")
			}
			g.line("kova_leave_fn();")
			g.line("return;")
			return nil
		}
		val, err := g.emitExpr(s.Value)
		if err != nil {
			return err
		}
		retT := g.info.Functions[g.curFn.Name].Return
		tmp := g.nextTmp("ret")
		g.line("%s %s = %s;", g.cType(retT), tmp, val)
		if g.fnArenaMode == 1 {
			g.line("kova_arena_rewind(_kova_fn_mark);")
		} else if g.fnArenaMode == 2 {
			g.line("if (%s.is_ok) { kova_arena_rewind(_kova_fn_mark); }", tmp)
		}
		g.line("kova_leave_fn();")
		g.line("return %s;", tmp)
		return nil

	case *ast.BreakStmt:
		g.line("break;")
		return nil

	case *ast.ContinueStmt:
		g.line("continue;")
		return nil

	case *ast.IfStmt:
		cond, err := g.emitExpr(s.Cond)
		if err != nil {
			return err
		}
		g.line("if (%s) {", cond)
		g.indent++
		for _, st := range s.Then.Stmts {
			if err := g.emitStmt(st); err != nil {
				return err
			}
		}
		g.indent--
		if s.Else != nil {
			switch e := s.Else.(type) {
			case *ast.BlockStmt:
				g.line("} else {")
				g.indent++
				for _, st := range e.Stmts {
					if err := g.emitStmt(st); err != nil {
						return err
					}
				}
				g.indent--
				g.line("}")
			case *ast.IfStmt:
				g.line("} else {")
				g.indent++
				if err := g.emitStmt(e); err != nil {
					return err
				}
				g.indent--
				g.line("}")
			}
		} else {
			g.line("}")
		}
		return nil

	case *ast.WhileStmt:
		g.line("while (true) {")
		g.indent++
		g.line("kova_fuel_tick();")
		cond, err := g.emitExpr(s.Cond)
		if err != nil {
			return err
		}
		g.line("if (!(%s)) { break; }", cond)
		for _, st := range s.Body.Stmts {
			if err := g.emitStmt(st); err != nil {
				return err
			}
		}
		g.indent--
		g.line("}")
		return nil

	case *ast.ForStmt:
		if rng, ok := s.Iter.(*ast.BinaryExpr); ok && rng.Op == lexer.DOTDOT {
			startExpr, err := g.emitExpr(rng.Left)
			if err != nil {
				return err
			}
			endExpr, err := g.emitExpr(rng.Right)
			if err != nil {
				return err
			}
			endTmp := g.nextTmp("end")
			g.line("for (int64_t kv_%s = %s, %s = %s; kv_%s < %s; kv_%s++) {", s.Var, startExpr, endTmp, endExpr, s.Var, endTmp, s.Var)
			g.indent++
			g.line("kova_fuel_tick();")
			for _, st := range s.Body.Stmts {
				if err := g.emitStmt(st); err != nil {
					return err
				}
			}
			g.indent--
			g.line("}")
			return nil
		}
		if lt, ok := g.info.ExprTypes[s.Iter].(*types.ListType); ok {
			iterExpr, err := g.emitExpr(s.Iter)
			if err != nil {
				return err
			}
			listTmp := g.nextTmp("list")
			idxTmp := g.nextTmp("i")
			g.line("%s %s = %s;", g.listTypeName(lt.Elem), listTmp, iterExpr)
			g.line("for (int64_t %s = 0; %s < %s.len; %s++) {", idxTmp, idxTmp, listTmp, idxTmp)
			g.indent++
			g.line("kova_fuel_tick();")
			g.line("%s kv_%s = %s.data[%s]; (void)kv_%s;", g.cType(lt.Elem), s.Var, listTmp, idxTmp, s.Var)
			for _, st := range s.Body.Stmts {
				if err := g.emitStmt(st); err != nil {
					return err
				}
			}
			g.indent--
			g.line("}")
			return nil
		}
		return fmt.Errorf("unsupported for-loop iterable in codegen")

	case *ast.ExprStmt:
		if m, ok := s.Expr.(*ast.MatchExpr); ok {
			return g.emitMatchStmt(m)
		}
		val, err := g.emitExpr(s.Expr)
		if err != nil {
			return err
		}
		g.line("%s;", val)
		return nil

	case *ast.BlockStmt:
		g.line("{")
		g.indent++
		for _, st := range s.Stmts {
			if err := g.emitStmt(st); err != nil {
				return err
			}
		}
		g.indent--
		g.line("}")
		return nil
	}
	return nil
}

func (g *cgen) emitElseIf(s *ast.IfStmt) error {
	cond, err := g.emitExpr(s.Cond)
	if err != nil {
		return err
	}
	fmt.Fprintf(&g.buf, "if (%s) {\n", cond)
	g.indent++
	for _, st := range s.Then.Stmts {
		if err := g.emitStmt(st); err != nil {
			return err
		}
	}
	g.indent--
	if s.Else != nil {
		switch e := s.Else.(type) {
		case *ast.BlockStmt:
			g.line("} else {")
			g.indent++
			for _, st := range e.Stmts {
				if err := g.emitStmt(st); err != nil {
					return err
				}
			}
			g.indent--
			g.line("}")
		case *ast.IfStmt:
			g.writeIndent()
			g.buf.WriteString("} else ")
			return g.emitElseIf(e)
		}
	} else {
		g.line("}")
	}
	return nil
}

func (g *cgen) emitMatchStmt(m *ast.MatchExpr) error {
	subj, err := g.emitExpr(m.Subject)
	if err != nil {
		return err
	}
	subjT := g.info.ExprTypes[m.Subject]
	tmp := g.nextTmp("match")
	g.line("%s %s = %s;", g.cType(subjT), tmp, subj)

	for i, arm := range m.Arms {
		prefix := "if"
		if i > 0 {
			prefix = "else if"
		}
		cond, bindingLine := g.matchArmCond(tmp, subjT, arm.Pattern)
		if cond == "" {
			if i == 0 {
				g.line("{")
			} else {
				g.line("else {")
			}
		} else {
			g.line("%s (%s) {", prefix, cond)
		}
		g.indent++
		if bindingLine != "" {
			g.line("%s", bindingLine)
		}
		if arm.Block != nil {
			for _, st := range arm.Block.Stmts {
				if err := g.emitStmt(st); err != nil {
					return err
				}
			}
		} else if arm.Body != nil {
			body, err := g.emitExpr(arm.Body)
			if err != nil {
				return err
			}
			g.line("%s;", body)
		}
		g.indent--
		g.line("}")
	}
	return nil
}

func (g *cgen) matchArmCond(subjVar string, subjT types.Type, pat ast.Pattern) (string, string) {
	switch pat.Kind {
	case "wildcard":
		return "", ""
	case "ident":
		return "", fmt.Sprintf("%s kv_%s = %s; (void)kv_%s;", g.cType(subjT), pat.Name, subjVar, pat.Name)
	case "int":
		return fmt.Sprintf("%s == %sLL", subjVar, cleanNum(pat.Literal)), ""
	case "bool":
		return fmt.Sprintf("%s == %s", subjVar, pat.Literal), ""
	case "string":
		return fmt.Sprintf("kova_str_eq(%s, %s)", subjVar, cQuoteString(pat.Literal)), ""
	case "variant":
		switch st := subjT.(type) {
		case *types.OptionType:
			if pat.Name == "Some" {
				bind := ""
				if len(pat.Bindings) == 1 && pat.Bindings[0] != "_" {
					bind = fmt.Sprintf("%s kv_%s = %s.value; (void)kv_%s;", g.cType(st.Inner), pat.Bindings[0], subjVar, pat.Bindings[0])
				}
				return fmt.Sprintf("%s.is_some", subjVar), bind
			}
			return fmt.Sprintf("!%s.is_some", subjVar), ""
		case *types.ResultType:
			if pat.Name == "Ok" {
				bind := ""
				if len(pat.Bindings) == 1 && pat.Bindings[0] != "_" {
					bind = fmt.Sprintf("%s kv_%s = %s.ok; (void)kv_%s;", g.cType(st.Ok), pat.Bindings[0], subjVar, pat.Bindings[0])
				}
				return fmt.Sprintf("%s.is_ok", subjVar), bind
			}
			bind := ""
			if len(pat.Bindings) == 1 && pat.Bindings[0] != "_" {
				bind = fmt.Sprintf("%s kv_%s = %s.err; (void)kv_%s;", g.cType(st.Err), pat.Bindings[0], subjVar, pat.Bindings[0])
			}
			return fmt.Sprintf("!%s.is_ok", subjVar), bind
		case *types.EnumType:
			sym := enumSymbol(st.Pkg, st.Name)
			payload := st.Variants[pat.Name]
			var binds []string
			for i, b := range pat.Bindings {
				if b == "_" || i >= len(payload) {
					continue
				}
				binds = append(binds, fmt.Sprintf("%s kv_%s = %s.data.v_%s.f%d; (void)kv_%s;", g.cType(payload[i]), b, subjVar, pat.Name, i, b))
			}
			return fmt.Sprintf("%s.tag == %s_TAG_%s", subjVar, sym, pat.Name), strings.Join(binds, " ")
		}
	}
	return "", ""
}

func (g *cgen) emitExpr(expr ast.Expr) (string, error) {
	switch e := expr.(type) {
	case *ast.IntLit:
		return cleanNum(e.Raw) + "LL", nil
	case *ast.FloatLit:
		return cleanNum(e.Raw), nil
	case *ast.StringLit:
		return cQuoteString(e.Value), nil
	case *ast.BoolLit:
		if e.Value {
			return "true", nil
		}
		return "false", nil
	case *ast.Ident:
		if e.Name == "None" {
			t := g.info.ExprTypes[e]
			return fmt.Sprintf("((%s){ .is_some = false })", g.cType(t)), nil
		}
		if g.ptrVars[e.Name] {
			return fmt.Sprintf("(*kv_%s)", e.Name), nil
		}
		return "kv_" + e.Name, nil

	case *ast.UnaryExpr:
		// H2 fix: handle -9223372036854775808 (INT64_MIN) without C literal overflow
		if e.Op == lexer.MINUS {
			if il, ok := e.Operand.(*ast.IntLit); ok && cleanNum(il.Raw) == "9223372036854775808" {
				return "INT64_MIN", nil
			}
		}
		op, err := g.emitExpr(e.Operand)
		if err != nil {
			return "", err
		}
		if e.Op == lexer.MINUS {
			if g.info.ExprTypes[e].Equals(types.Int) {
				return fmt.Sprintf("kova_sub_i64(0LL, %s)", op), nil
			}
			return fmt.Sprintf("(-(%s))", op), nil
		}
		return fmt.Sprintf("(!(%s))", op), nil

	case *ast.BinaryExpr:
		// CRITICAL FIX (Round 2): True short-circuiting for && and || using control flow
		// so side-effects/temps/bounds-checks on RHS NEVER execute when LHS short-circuits!
		if e.Op == lexer.AND || e.Op == lexer.OR {
			l, err := g.emitExpr(e.Left)
			if err != nil {
				return "", err
			}
			scTmp := g.nextTmp("sc")
			g.line("bool %s = %s;", scTmp, l)
			if e.Op == lexer.AND {
				g.line("if (%s) {", scTmp)
			} else {
				g.line("if (!%s) {", scTmp)
			}
			g.indent++
			r, err := g.emitExpr(e.Right)
			if err != nil {
				return "", err
			}
			g.line("%s = %s;", scTmp, r)
			g.indent--
			g.line("}")
			return scTmp, nil
		}
		// H1 fix: evaluate left then right into temporaries to guarantee strict left-to-right order!
		lt := g.info.ExprTypes[e.Left]
		rt := g.info.ExprTypes[e.Right]
		lRaw, err := g.emitExpr(e.Left)
		if err != nil {
			return "", err
		}
		l := g.nextTmp("lhs")
		g.line("%s %s = %s;", g.cType(lt), l, lRaw)
		rRaw, err := g.emitExpr(e.Right)
		if err != nil {
			return "", err
		}
		r := g.nextTmp("rhs")
		g.line("%s %s = %s;", g.cType(rt), r, rRaw)
		switch e.Op {
		case lexer.PLUS:
			if lt.Equals(types.String) {
				return fmt.Sprintf("kova_str_concat(%s, %s)", l, r), nil
			}
			if lt.Equals(types.Int) {
				return fmt.Sprintf("kova_add_i64(%s, %s)", l, r), nil
			}
			return fmt.Sprintf("((%s) + (%s))", l, r), nil
		case lexer.MINUS:
			if lt.Equals(types.Int) {
				return fmt.Sprintf("kova_sub_i64(%s, %s)", l, r), nil
			}
			return fmt.Sprintf("((%s) - (%s))", l, r), nil
		case lexer.STAR:
			if lt.Equals(types.Int) {
				return fmt.Sprintf("kova_mul_i64(%s, %s)", l, r), nil
			}
			return fmt.Sprintf("((%s) * (%s))", l, r), nil
		case lexer.SLASH:
			if lt.Equals(types.Int) {
				return fmt.Sprintf("kova_div_i64(%s, %s)", l, r), nil
			}
			return fmt.Sprintf("((%s) / (%s))", l, r), nil
		case lexer.PERCENT:
			return fmt.Sprintf("kova_mod_i64(%s, %s)", l, r), nil
		case lexer.EQ:
			if lt.Equals(types.String) {
				return fmt.Sprintf("kova_str_eq(%s, %s)", l, r), nil
			}
			if _, ok := lt.(*types.EnumType); ok {
				return fmt.Sprintf("((%s).tag == (%s).tag)", l, r), nil
			}
			return fmt.Sprintf("((%s) == (%s))", l, r), nil
		case lexer.NEQ:
			if lt.Equals(types.String) {
				return fmt.Sprintf("(!kova_str_eq(%s, %s))", l, r), nil
			}
			if _, ok := lt.(*types.EnumType); ok {
				return fmt.Sprintf("((%s).tag != (%s).tag)", l, r), nil
			}
			return fmt.Sprintf("((%s) != (%s))", l, r), nil
		default:
			return fmt.Sprintf("((%s) %s (%s))", l, e.Op.String(), r), nil
		}

	case *ast.FieldExpr:
		// Unit enum variant: EnumName::Variant
		if et, ok := g.info.ExprTypes[e.Object].(*types.EnumType); ok {
			sym := enumSymbol(et.Pkg, et.Name)
			return fmt.Sprintf("((%s){ .tag = %s_TAG_%s })", sym, sym, e.Field), nil
		}
		obj, err := g.emitExpr(e.Object)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("(%s.kf_%s)", obj, e.Field), nil

	case *ast.ListLit:
		lt, ok := g.info.ExprTypes[e].(*types.ListType)
		if !ok {
			return "", fmt.Errorf("list literal missing resolved ListType")
		}
		listName := g.listTypeName(lt.Elem)
		tmp := g.nextTmp("list")
		g.line("%s %s = %s_new();", listName, tmp, listName)
		for _, el := range e.Elements {
			ev, err := g.emitOwnedValue(el)
			if err != nil {
				return "", err
			}
			g.line("%s_push(&%s, %s);", listName, tmp, ev)
		}
		return tmp, nil

	case *ast.IndexExpr:
		objT := g.info.ExprTypes[e.Object]
		lt, ok := objT.(*types.ListType)
		if !ok {
			return "", fmt.Errorf("unsupported index target %T", objT)
		}
		listName := g.listTypeName(lt.Elem)
		objPtr, err := g.emitListPtr(e.Object)
		if err != nil {
			return "", err
		}
		idxVal, err := g.emitExpr(e.Index)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%s_get(%s, %s)", listName, objPtr, idxVal), nil

	case *ast.StructLit:
		st := g.info.Structs[e.TypeName]
		valMap := make(map[string]string)
		for _, f := range e.Fields {
			v, err := g.emitOwnedValue(f.Value)
			if err != nil {
				return "", err
			}
			valMap[f.Name] = v
		}
		var parts []string
		for _, fname := range st.FieldOrder {
			parts = append(parts, fmt.Sprintf(".kf_%s = %s", fname, valMap[fname]))
		}
		return fmt.Sprintf("((%s){ %s })", structSymbol(st.Pkg, e.TypeName), strings.Join(parts, ", ")), nil

	case *ast.TryExpr:
		inner, err := g.emitExpr(e.Expr)
		if err != nil {
			return "", err
		}
		innerT := g.info.ExprTypes[e.Expr]
		tmp := g.nextTmp("try")
		g.line("%s %s = %s;", g.cType(innerT), tmp, inner)
		if _, ok := innerT.(*types.OptionType); ok {
			fnRetT := g.info.Functions[g.curFn.Name].Return
			g.line("if (!%s.is_some) { kova_leave_fn(); return ((%s){ .is_some = false }); }", tmp, g.cType(fnRetT))
			return tmp + ".value", nil
		}
		fnRetT := g.info.Functions[g.curFn.Name].Return
		g.line("if (!%s.is_ok) { kova_leave_fn(); return ((%s){ .is_ok = false, .err = %s.err }); }", tmp, g.cType(fnRetT), tmp)
		return tmp + ".ok", nil

	case *ast.MatchExpr:
		resT := g.info.ExprTypes[e]
		resTmp := g.nextTmp("mres")
		g.line("%s %s = {0};", g.cType(resT), resTmp)
		subj, err := g.emitExpr(e.Subject)
		if err != nil {
			return "", err
		}
		subjT := g.info.ExprTypes[e.Subject]
		subjTmp := g.nextTmp("match")
		g.line("%s %s = %s;", g.cType(subjT), subjTmp, subj)
		for i, arm := range e.Arms {
			prefix := "if"
			if i > 0 {
				prefix = "else if"
			}
			cond, bindingLine := g.matchArmCond(subjTmp, subjT, arm.Pattern)
			if cond == "" {
				if i == 0 {
					g.line("{")
				} else {
					g.line("else {")
				}
			} else {
				g.line("%s (%s) {", prefix, cond)
			}
			g.indent++
			if bindingLine != "" {
				g.line("%s", bindingLine)
			}
			if arm.Body != nil {
				b, err := g.emitExpr(arm.Body)
				if err != nil {
					return "", err
				}
				g.line("%s = %s;", resTmp, b)
			}
			g.indent--
			g.line("}")
		}
		return resTmp, nil

	case *ast.CallExpr:
		return g.emitCall(e)
	}
	return "", fmt.Errorf("unsupported expression %T in v0.1 codegen", expr)
}

func (g *cgen) emitCall(e *ast.CallExpr) (string, error) {
	// Built-in constructors: Some, Ok, Err
	if id, ok := e.Callee.(*ast.Ident); ok {
		switch id.Name {
		case "Some":
			v, err := g.emitOwnedValue(e.Args[0])
			if err != nil {
				return "", err
			}
			ct := g.cType(g.info.ExprTypes[e])
			return fmt.Sprintf("((%s){ .is_some = true, .value = %s })", ct, v), nil
		case "Ok":
			v, err := g.emitOwnedValue(e.Args[0])
			if err != nil {
				return "", err
			}
			ct := g.cType(g.info.ExprTypes[e])
			return fmt.Sprintf("((%s){ .is_ok = true, .ok = %s, .err = \"\" })", ct, v), nil
		case "Err":
			v, err := g.emitOwnedValue(e.Args[0])
			if err != nil {
				return "", err
			}
			ct := g.cType(g.info.ExprTypes[e])
			return fmt.Sprintf("((%s){ .is_ok = false, .err = %s })", ct, v), nil
		}
	}

	// Built-in module calls, method calls, enum constructors, and imported package calls
	if fe, ok := e.Callee.(*ast.FieldExpr); ok {
		// 0. Built-in Map::new()
		if id, ok := fe.Object.(*ast.Ident); ok && id.Name == "Map" && fe.Field == "new" {
			mt := g.info.ExprTypes[e].(*types.MapType)
			return fmt.Sprintf("%s_new()", g.mapTypeName(mt)), nil
		}

		// 1. User enum payload variant constructor: EnumName::Variant(arg0, arg1, ...)
		if et, ok := g.info.ExprTypes[fe.Object].(*types.EnumType); ok {
			sym := enumSymbol(et.Pkg, et.Name)
			var inits []string
			for i, a := range e.Args {
				av, err := g.emitOwnedValue(a)
				if err != nil {
					return "", err
				}
				inits = append(inits, fmt.Sprintf(".f%d = %s", i, av))
			}
			return fmt.Sprintf("((%s){ .tag = %s_TAG_%s, .data.v_%s = { %s } })", sym, sym, fe.Field, fe.Field, strings.Join(inits, ", ")), nil
		}

		// 2. Built-in List<T> methods: .len(), .push(x)
		if lt, ok := g.info.ExprTypes[fe.Object].(*types.ListType); ok {
			listName := g.listTypeName(lt.Elem)
			objPtr, err := g.emitListPtr(fe.Object)
			if err != nil {
				return "", err
			}
			switch fe.Field {
			case "len":
				return fmt.Sprintf("%s_len(%s)", listName, objPtr), nil
			case "push":
				av, err := g.emitOwnedValue(e.Args[0])
				if err != nil {
					return "", err
				}
				return fmt.Sprintf("%s_push(%s, %s)", listName, objPtr, av), nil
			}
		}

		// 2b. Built-in Map<K, V> methods: .len(), .set(k, v), .get(k), .has(k), .remove(k)
		if mt, ok := g.info.ExprTypes[fe.Object].(*types.MapType); ok {
			mapName := g.mapTypeName(mt)
			objPtr, err := g.emitMapPtr(fe.Object)
			if err != nil {
				return "", err
			}
			switch fe.Field {
			case "len":
				return fmt.Sprintf("%s_len(%s)", mapName, objPtr), nil
			case "set":
				kv, err := g.emitArgTemp(e.Args[0])
				if err != nil {
					return "", err
				}
				vv, err := g.emitArgTemp(e.Args[1])
				if err != nil {
					return "", err
				}
				return fmt.Sprintf("%s_set(%s, %s, %s)", mapName, objPtr, kv, vv), nil
			case "get":
				kv, err := g.emitExpr(e.Args[0])
				if err != nil {
					return "", err
				}
				return fmt.Sprintf("%s_get(%s, %s)", mapName, objPtr, kv), nil
			case "has":
				kv, err := g.emitExpr(e.Args[0])
				if err != nil {
					return "", err
				}
				return fmt.Sprintf("%s_has(%s, %s)", mapName, objPtr, kv), nil
			case "remove":
				kv, err := g.emitExpr(e.Args[0])
				if err != nil {
					return "", err
				}
				return fmt.Sprintf("%s_remove(%s, %s)", mapName, objPtr, kv), nil
			}
		}

		// 3. Built-in String.len()
		if g.info.ExprTypes[fe.Object] != nil && g.info.ExprTypes[fe.Object].Equals(types.String) && fe.Field == "len" {
			ov, err := g.emitExpr(fe.Object)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("kova_str_len(%s)", ov), nil
		}

		if mod, ok := fe.Object.(*ast.Ident); ok {
			// Defense in depth (C1 & H4): check imported package aliases BEFORE built-in module names
			if depName, ok := g.curPkg.ImportAlias[mod.Name]; ok {
				depPkg := g.pkgMap[depName]
				var sig *types.FnType
				if depPkg != nil {
					sig = depPkg.TypeInfo.Functions[fe.Field]
				}
				args, err := g.emitCallArgs(e.Args, sig)
				if err != nil {
					return "", err
				}
				return fmt.Sprintf("%s(%s)", fnSymbol(depName, fe.Field), strings.Join(args, ", ")), nil
			}

			switch mod.Name {
			case "console":
				if len(e.Args) < 1 {
					return "", fmt.Errorf("console.%s requires 1 argument", fe.Field)
				}
				arg, err := g.emitExpr(e.Args[0])
				if err != nil {
					return "", err
				}
				return fmt.Sprintf("kova_console_%s(%s)", fe.Field, arg), nil
			case "clock":
				return "kova_clock_now()", nil
			case "str":
				switch fe.Field {
				case "contains", "starts_with", "ends_with":
					if len(e.Args) < 2 {
						return "", fmt.Errorf("str.%s requires 2 arguments", fe.Field)
					}
					a0, err := g.emitArgTemp(e.Args[0])
					if err != nil {
						return "", err
					}
					a1, err := g.emitArgTemp(e.Args[1])
					if err != nil {
						return "", err
					}
					return fmt.Sprintf("kova_std_str_%s(%s, %s)", fe.Field, a0, a1), nil
				case "trim", "to_upper", "to_lower", "from_int", "to_int":
					if len(e.Args) < 1 {
						return "", fmt.Errorf("str.%s requires 1 argument", fe.Field)
					}
					a0, err := g.emitExpr(e.Args[0])
					if err != nil {
						return "", err
					}
					return fmt.Sprintf("kova_std_str_%s(%s)", fe.Field, a0), nil
				}
			case "json":
				switch fe.Field {
				case "encode_map":
					if len(e.Args) < 1 {
						return "", fmt.Errorf("json.encode_map requires 1 argument")
					}
					ptr, err := g.emitMapPtr(e.Args[0])
					if err != nil {
						return "", err
					}
					return fmt.Sprintf("kova_std_json_encode_map(%s)", ptr), nil
				case "decode_object":
					if len(e.Args) < 1 {
						return "", fmt.Errorf("json.decode_object requires 1 argument")
					}
					a0, err := g.emitExpr(e.Args[0])
					if err != nil {
						return "", err
					}
					return fmt.Sprintf("kova_std_json_decode_object(%s)", a0), nil
				case "get_string":
					if len(e.Args) < 2 {
						return "", fmt.Errorf("json.get_string requires 2 arguments")
					}
					a0, err := g.emitArgTemp(e.Args[0])
					if err != nil {
						return "", err
					}
					a1, err := g.emitArgTemp(e.Args[1])
					if err != nil {
						return "", err
					}
					return fmt.Sprintf("kova_std_json_get_string(%s, %s)", a0, a1), nil
				}
			case "env":
				if len(e.Args) < 1 {
					return "", fmt.Errorf("env.get requires 1 argument")
				}
				arg, err := g.emitExpr(e.Args[0])
				if err != nil {
					return "", err
				}
				arrName, count, wildcard := g.emitPermScopeArray("env")
				return fmt.Sprintf("kova_env_get_guarded(%s, %s, %d, %t)", arg, arrName, count, wildcard), nil
			case "net":
				if fe.Field == "get" {
					if len(e.Args) < 1 {
						return "", fmt.Errorf("net.get requires 1 argument")
					}
					u, err := g.emitExpr(e.Args[0])
					if err != nil {
						return "", err
					}
					arrName, count, wildcard := g.emitPermScopeArray("net")
					return fmt.Sprintf("kova_net_request_guarded(\"GET\", %s, \"\", %s, %d, %t)", u, arrName, count, wildcard), nil
				}
				if fe.Field == "post" {
					if len(e.Args) < 2 {
						return "", fmt.Errorf("net.post requires 2 arguments")
					}
					u, err := g.emitArgTemp(e.Args[0])
					if err != nil {
						return "", err
					}
					b, err := g.emitArgTemp(e.Args[1])
					if err != nil {
						return "", err
					}
					arrName, count, wildcard := g.emitPermScopeArray("net")
					return fmt.Sprintf("kova_net_request_guarded(\"POST\", %s, %s, %s, %d, %t)", u, b, arrName, count, wildcard), nil
				}
			case "fs":
				if fe.Field == "read" {
					if len(e.Args) < 1 {
						return "", fmt.Errorf("fs.read requires 1 argument")
					}
					arg, err := g.emitExpr(e.Args[0])
					if err != nil {
						return "", err
					}
					arrName, count, wildcard := g.emitPermScopeArray("fs.read")
					return fmt.Sprintf("kova_fs_read_guarded(%s, %s, %d, %t)", arg, arrName, count, wildcard), nil
				}
				if fe.Field == "write" {
					if len(e.Args) < 2 {
						return "", fmt.Errorf("fs.write requires 2 arguments")
					}
					p, err := g.emitArgTemp(e.Args[0])
					if err != nil {
						return "", err
					}
					d, err := g.emitArgTemp(e.Args[1])
					if err != nil {
						return "", err
					}
					arrName, count, wildcard := g.emitPermScopeArray("fs.write")
					return fmt.Sprintf("kova_fs_write_guarded(%s, %s, %s, %d, %t)", p, d, arrName, count, wildcard), nil
				}
			}
		}
	}

	// User-defined function call within the current package
	if id, ok := e.Callee.(*ast.Ident); ok {
		sig := g.info.Functions[id.Name]
		args, err := g.emitCallArgs(e.Args, sig)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%s(%s)", fnSymbol(g.curPkg.Name, id.Name), strings.Join(args, ", ")), nil
	}

	return "", fmt.Errorf("unsupported call target in v0.1 codegen")
}

func (g *cgen) emitArgTemp(a ast.Expr) (string, error) {
	ae, err := g.emitExpr(a)
	if err != nil {
		return "", err
	}
	if at := g.info.ExprTypes[a]; at != nil && !at.Equals(types.Void) {
		tmp := g.nextTmp("arg")
		g.line("%s %s = %s;", g.cType(at), tmp, ae)
		return tmp, nil
	}
	return ae, nil
}

func (g *cgen) emitCallArgs(rawArgs []ast.Expr, sig *types.FnType) ([]string, error) {
	hasMutParam := false
	if sig != nil {
		for _, p := range sig.Params {
			if p.Mutable {
				hasMutParam = true
				break
			}
		}
	}
	type deferredMutableArg struct {
		expr      ast.Expr
		indexes   map[*ast.IndexExpr]string
		name      string
		argType   types.Type
	}
	var deferred []deferredMutableArg
	var args []string
	for i, a := range rawArgs {
		if sig != nil && i < len(sig.Params) && sig.Params[i].Mutable {
			if !isLValueExpr(a) {
				return nil, fmt.Errorf("mutable argument %d is not an assignable lvalue", i+1)
			}
			indexes := make(map[*ast.IndexExpr]string)
			if err := g.emitLValueIndexTemps(a, indexes); err != nil {
				return nil, err
			}
			name := g.nextTmp("mut")
			deferred = append(deferred, deferredMutableArg{
				expr: a, indexes: indexes, name: name, argType: g.info.ExprTypes[a],
			})
			args = append(args, name)
			continue
		}
		var ae string
		var err error
		if hasMutParam {
			ae, err = g.emitOwnedValue(a)
		} else {
			ae, err = g.emitExpr(a)
		}
		if err != nil {
			return nil, err
		}
		// H1 fix: evaluate every call argument strictly left-to-right into a temporary
		if at := g.info.ExprTypes[a]; at != nil && !at.Equals(types.Void) {
			tmp := g.nextTmp("arg")
			g.line("%s %s = %s;", g.cType(at), tmp, ae)
			args = append(args, tmp)
		} else {
			args = append(args, ae)
		}
	}
	for _, arg := range deferred {
		ptrExpr, err := g.emitLValuePtrWithIndexes(arg.expr, arg.indexes)
		if err != nil {
			return nil, err
		}
		g.line("%s* %s = %s;", g.cType(arg.argType), arg.name, ptrExpr)
	}
	return args, nil
}

func (g *cgen) emitPermScopeArray(kind string) (string, int, bool) {
	var scopes []string
	wildcard := false
	if g.permRes != nil && g.curFn != nil {
		for _, p := range g.permRes.FnPerms[g.curFn.Name] {
			if p.Kind == kind {
				if p.Wildcard {
					wildcard = true
				} else {
					scopes = append(scopes, strconv.Quote(p.Scope))
				}
			}
		}
	}
	if len(scopes) == 0 {
		return "NULL", 0, wildcard
	}
	name := g.nextTmp("scopes")
	g.line("static const char* const %s[] = { %s };", name, strings.Join(scopes, ", "))
	return name, len(scopes), wildcard
}

// emitOwnedValue evaluates expr and deep-clones container/aggregate values (List, Struct, Map)
// so copying into bindings, structs, lists, .push(), or enums NEVER aliases mutable backing storage.
func (g *cgen) emitOwnedValue(expr ast.Expr) (string, error) {
	val, err := g.emitExpr(expr)
	if err != nil {
		return "", err
	}
	vt := g.info.ExprTypes[expr]
	switch t := vt.(type) {
	case *types.ListType:
		if _, isLit := expr.(*ast.ListLit); !isLit {
			src := g.nextTmp("src")
			ln := g.listTypeName(t.Elem)
			g.line("%s %s = %s;", ln, src, val)
			cloned := g.nextTmp("own")
			g.line("%s %s = %s_clone(&%s);", ln, cloned, ln, src)
			return cloned, nil
		}
	case *types.StructType:
		if _, isLit := expr.(*ast.StructLit); !isLit {
			src := g.nextTmp("src")
			sym := structSymbol(t.Pkg, t.Name)
			g.line("%s %s = %s;", sym, src, val)
			cloned := g.nextTmp("own")
			g.line("%s %s = %s_clone(&%s);", sym, cloned, sym, src)
			return cloned, nil
		}
	case *types.MapType:
		if !isMapNewCall(expr) {
			src := g.nextTmp("src")
			mn := g.mapTypeName(t)
			g.line("%s %s = %s;", mn, src, val)
			cloned := g.nextTmp("own")
			g.line("%s %s = %s_clone(&%s);", mn, cloned, mn, src)
			return cloned, nil
		}
	}
	return val, nil
}

// emitLValuePtr resolves any assignable lvalue (Ident, FieldExpr, IndexExpr to arbitrary depth)
// into a C pointer expression, evaluating index sub-expressions once into temporaries.
func (g *cgen) emitLValuePtr(expr ast.Expr) (string, error) {
	return g.emitLValuePtrWithIndexes(expr, nil)
}

func (g *cgen) emitLValueIndexTemps(expr ast.Expr, indexes map[*ast.IndexExpr]string) error {
	switch e := expr.(type) {
	case *ast.FieldExpr:
		return g.emitLValueIndexTemps(e.Object, indexes)
	case *ast.IndexExpr:
		if err := g.emitLValueIndexTemps(e.Object, indexes); err != nil {
			return err
		}
		if _, ok := g.info.ExprTypes[e.Object].(*types.ListType); !ok {
			return nil
		}
		idxVal, err := g.emitExpr(e.Index)
		if err != nil {
			return err
		}
		idxTmp := g.nextTmp("idx")
		g.line("int64_t %s = %s;", idxTmp, idxVal)
		indexes[e] = idxTmp
	}
	return nil
}

func (g *cgen) emitLValuePtrWithIndexes(expr ast.Expr, indexes map[*ast.IndexExpr]string) (string, error) {
	switch e := expr.(type) {
	case *ast.Ident:
		if g.ptrVars[e.Name] {
			return "kv_" + e.Name, nil
		}
		return "&kv_" + e.Name, nil
	case *ast.FieldExpr:
		objPtr, err := g.emitLValuePtrWithIndexes(e.Object, indexes)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("&((%s)->kf_%s)", objPtr, e.Field), nil
	case *ast.IndexExpr:
		if lt, ok := g.info.ExprTypes[e.Object].(*types.ListType); ok {
			outerPtr, err := g.emitLValuePtrWithIndexes(e.Object, indexes)
			if err != nil {
				return "", err
			}
			idxTmp, ok := indexes[e]
			if !ok {
				idxVal, err := g.emitExpr(e.Index)
				if err != nil {
					return "", err
				}
				idxTmp = g.nextTmp("idx")
				g.line("int64_t %s = %s;", idxTmp, idxVal)
			}
			return fmt.Sprintf("%s_at(%s, %s)", g.listTypeName(lt.Elem), outerPtr, idxTmp), nil
		}
	}
	return "", fmt.Errorf("expression %T is not a valid lvalue", expr)
}

func isLValueExpr(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.Ident:
		return true
	case *ast.FieldExpr:
		return isLValueExpr(e.Object)
	case *ast.IndexExpr:
		return isLValueExpr(e.Object)
	}
	return false
}

func (g *cgen) emitListPtr(expr ast.Expr) (string, error) {
	return g.emitListPtrWithIndexes(expr, nil)
}

func (g *cgen) emitListPtrWithIndexes(expr ast.Expr, indexes map[*ast.IndexExpr]string) (string, error) {
	if isLValueExpr(expr) {
		return g.emitLValuePtrWithIndexes(expr, indexes)
	}
	v, err := g.emitExpr(expr)
	if err != nil {
		return "", err
	}
	lt := g.info.ExprTypes[expr].(*types.ListType)
	tmp := g.nextTmp("lref")
	g.line("%s %s = %s;", g.listTypeName(lt.Elem), tmp, v)
	return "&" + tmp, nil
}

func (g *cgen) emitMapPtr(expr ast.Expr) (string, error) {
	if isLValueExpr(expr) {
		return g.emitLValuePtr(expr)
	}
	v, err := g.emitExpr(expr)
	if err != nil {
		return "", err
	}
	mt := g.info.ExprTypes[expr].(*types.MapType)
	tmp := g.nextTmp("mref")
	g.line("%s %s = %s;", g.mapTypeName(mt), tmp, v)
	return "&" + tmp, nil
}

func isMapNewCall(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	fe, ok := call.Callee.(*ast.FieldExpr)
	if !ok || fe.Field != "new" {
		return false
	}
	id, ok := fe.Object.(*ast.Ident)
	return ok && id.Name == "Map"
}

// cQuoteString formats a Go string as a safe C11 string literal:
// - Escapes `?` as `\?` to prevent C11 trigraph conversion (e.g. `??/` -> `\`) [H2]
// - Uses 3-digit octal escapes `\000` for NUL/control bytes so `"a\0b"` never swallows `b` [H5]
func cQuoteString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '?':
			b.WriteString(`\?`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 || c >= 0x7f {
				fmt.Fprintf(&b, `\%03o`, c)
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func cleanNum(raw string) string {
	return strings.ReplaceAll(raw, "_", "")
}
