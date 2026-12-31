package types

import (
	"testing"

	"kova/internal/diag"
	"kova/internal/parser"
)

func checkSrc(t *testing.T, src string) *diag.Bag {
	t.Helper()
	var diags diag.Bag
	prog := parser.Parse("test.kova", src, &diags)
	if diags.HasErrors() {
		for _, d := range diags.All() {
			t.Fatalf("unexpected parse error:\n%s", d.Format(src))
		}
	}
	Check(prog, &diags)
	return &diags
}

func TestValidProgramTypeChecksCleanly(t *testing.T) {
	src := `struct User {
    name: String,
    age: Int
}

enum Role {
    Admin,
    Member(Int)
}

fn find_user(id: Int) -> Option<User> {
    if id == 1 {
        return Some(User { name: "Ada", age: 30 })
    }
    return None
}

fn greet(id: Int) -> Result<String, String>
    needs env("APP_NAME")
    needs console
{
    let app = env.get("APP_NAME")?
    let mut count = 0
    for i in 0..3 {
        count += i
    }
    let role = Role::Member(count)
    let label = match role {
        Role::Admin => "admin"
        Role::Member(n) => "member"
    }
    let u = find_user(id)
    let msg = match u {
        Some(user) => app + ": " + user.name + " (" + label + ")"
        None => "not found"
    }
    console.println(msg)
    return Ok(msg)
}
`
	diags := checkSrc(t, src)
	if diags.HasErrors() {
		for _, d := range diags.All() {
			t.Errorf("unexpected type error:\n%s", d.Format(src))
		}
	}
}

func TestTypeSafetyErrorCases(t *testing.T) {
	cases := []struct {
		name string
		src  string
		code string
	}{
		{
			name: "immutable variable mutation",
			src:  `fn f() { let x = 1` + "\n" + `x = 2 }`,
			code: "E207",
		},
		{
			name: "immutable param passed to mut param",
			src:  `fn inc(mut x: Int) { x += 1 }` + "\n" + `fn f() { let a = 1` + "\n" + `inc(a) }`,
			code: "E207",
		},
		{
			name: "missing return on else branch",
			src:  `fn f(b: Bool) -> Int { if b { return 1 } }`,
			code: "E205",
		},
		{
			name: "non-bool if condition",
			src:  `fn f() { if 1 { } }`,
			code: "E211",
		},
		{
			name: "int plus float rejected",
			src:  `fn f() -> Float { return 1 + 2.5 }`,
			code: "E216",
		},
		{
			name: "missing struct field",
			src:  `struct S { a: Int, b: String }` + "\n" + `fn f() -> S { return S { a: 1 } }`,
			code: "E221",
		},
		{
			name: "non-exhaustive match on Option",
			src:  `fn f(x: Option<Int>) -> Int { return match x { Some(v) => v } }`,
			code: "E225",
		},
		{
			name: "non-exhaustive match on Enum",
			src:  `enum E { A, B }` + "\n" + `fn f(x: E) -> Int { return match x { E::A => 1 } }`,
			code: "E225",
		},
		{
			name: "try operator in non-Result function",
			src:  `fn f() -> Int needs env("K") { let v = env.get("K")?` + "\n" + `return 0 }`,
			code: "E219",
		},
		{
			name: "break outside loop",
			src:  `fn f() { break }`,
			code: "E210",
		},
		{
			name: "list element type mismatch",
			src:  `fn f() { let xs = [1, "two"] }`,
			code: "E220",
		},
		{
			name: "push on immutable list",
			src:  `fn f() { let xs = [1, 2]` + "\n" + `xs.push(3) }`,
			code: "E207",
		},
		{
			name: "equality on payload enum rejected",
			src:  `enum E { A(Int), B }` + "\n" + `fn f(x: E, y: E) -> Bool { return x == y }`,
			code: "E216",
		},
		{
			name: "set on immutable map rejected",
			src:  `fn f() { let m: Map<String, Int> = Map::new()` + "\n" + `m.set("a", 1) }`,
			code: "E207",
		},
		{
			name: "remove on immutable map rejected",
			src:  `fn f() { let m: Map<String, Int> = Map::new()` + "\n" + `let _ = m.remove("a") }`,
			code: "E207",
		},
		{
			name: "unhashable float map key rejected",
			src:  `fn f() { let m: Map<Float, Int> = Map::new() }`,
			code: "E203",
		},
		{
			name: "Map::new without type annotation rejected",
			src:  `fn f() { let m = Map::new() }`,
			code: "E213",
		},
		{
			name: "unsupported Map value type rejected cleanly",
			src:  `struct S { x: Int }` + "\n" + `fn f() { let m: Map<String, S> = Map::new() }`,
			code: "E203",
		},
		{
			name: "C3: non-exhaustive match with bare unit enum variant rejected",
			src:  `enum Role { Admin, Guest }` + "\n" + `fn f(r: Role) -> Int { return match r { Admin => 1 } }`,
			code: "E225",
		},
		{
			name: "H3: self-referencing struct rejected cleanly with E227",
			src:  `struct N { next: N }` + "\n" + `fn f() {}`,
			code: "E227",
		},
		{
			name: "H2: integer literal exceeding 64-bit range rejected with E226",
			src:  `fn f() { let x = 99999999999999999999 }`,
			code: "E226",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			diags := checkSrc(t, tc.src)
			if !diags.HasErrors() {
				t.Fatalf("expected error %s, got none", tc.code)
			}
			found := false
			for _, d := range diags.All() {
				if d.Code == tc.code {
					found = true
				}
			}
			if !found {
				t.Errorf("expected error code %s, got:", tc.code)
				for _, d := range diags.All() {
					t.Errorf("  %s", d.Format(tc.src))
				}
			}
		})
	}
}


func TestRound3DuplicateLetInSameScopeRejected(t *testing.T) {
	// Duplicate `let` in the same block must be rejected with E202 (not fail later in GCC)
	dupSrc := `fn main() {
    let x = 1
    let x = 2
}
`
	diags := checkSrc(t, dupSrc)
	if !diags.HasErrors() {
		t.Fatalf("expected E202 duplicate variable error for duplicate `let x` in same scope")
	}
	found := false
	for _, d := range diags.All() {
		if d.Code == "E202" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected diagnostic code E202, got: %+v", diags.All())
	}

	// Shadowing in an inner block must STILL be allowed
	shadowSrc := `fn main() {
    let x = 1
    if true {
        let x = x + 1
    }
}
`
	diagsShadow := checkSrc(t, shadowSrc)
	if diagsShadow.HasErrors() {
		t.Fatalf("inner-block shadowing should still be allowed, got: %+v", diagsShadow.All())
	}
}


func TestRound3ParamDuplicateAndBodyRedeclarationRejected(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{"duplicate_param", "fn f(x: Int, x: Int) -> Int { return x }\nfn main() {}\n"},
		{"redeclare_param_in_body", "fn f(x: Int) -> Int { let x = 2\n return x }\nfn main() {}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			diags := checkSrc(t, tc.src)
			if !diags.HasErrors() {
				t.Fatalf("expected E202 error for %s", tc.name)
			}
		})
	}
}


// TestSelfRedTeamCheckerGaps locks in every program found during the self red-team pass that
// previously passed the type checker and then crashed inside GCC (or compiled into type-confused C).
func TestSelfRedTeamCheckerGaps(t *testing.T) {
	cases := []struct {
		name string
		code string
		src  string
	}{
		{"option_of_list_annotated", "E203", "fn f() -> Option<List<Int>> { return None }\nfn main() {}\n"},
		{"option_of_list_inferred", "E203", "fn main() { let o = Some([1]) }\n"},
		{"result_of_list_inferred", "E203", "fn main() { let r = Ok([1]) }\n"},
		{"result_non_string_err", "E203", "fn f() -> Result<Int, Int> { return Err(5) }\nfn main() {}\n"},
		{"result_map_str_int", "E203", "fn f() -> Result<Map<String, Int>, String> { return Err(\"x\") }\nfn main() {}\n"},
		{"list_of_map_inferred", "E203", "fn main() { let mut m: Map<String, Int> = Map::new()\n let xs = [m] }\n"},
		{"list_of_list_of_struct", "E203", "struct P { x: Int }\nfn main() { let xs = [[P { x: 1 }]] }\n"},
		{"list_of_option_annotated", "E203", "fn f(xs: List<Option<Int>>) {}\nfn main() {}\n"},
		{"struct_equality", "E216", "struct P { x: Int }\nfn main() { let a = P { x: 1 }\n let b = P { x: 1 }\n let c = a == b }\n"},
		{"list_equality", "E216", "fn main() { let a = [1]\n let b = [1]\n let c = a != b }\n"},
		{"void_equality", "E216", "fn n() {}\nfn main() { let c = n() == n() }\n"},
		{"let_bind_void", "E206", "fn n() {}\nfn main() { let x = n() }\n"},
		{"arm_after_wildcard", "E225", "fn main() { let n = 2\n match n { _ => n 2 => n } }\n"},
		{"arm_after_catch_all_ident", "E225", "fn main() { let n = 2\n match n { x => x 2 => n } }\n"},
		{"empty_match", "E225", "fn main() { let xs = [1]\n match xs { } }\n"},
		{"float_match_no_wildcard", "E225", "fn main() { let f = 1.5\n match f { } }\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			diags := checkSrc(t, tc.src)
			found := false
			for _, d := range diags.All() {
				if d.Code == tc.code {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected %s for %s, got: %+v", tc.code, tc.name, diags.All())
			}
		})
	}

	// Supported combinations must keep type-checking cleanly (no over-restriction)
	okSrc := `struct P { x: Int }
enum Role { Admin, Guest }
fn a() -> Option<P> { return None }
fn b() -> Result<P, String> { return Err("e") }
fn c() -> Result<Map<String, String>, String> { return Err("e") }
fn d() -> Option<String> { return Some("s") }
fn main() {
    let grid = [[1, 2], [3, 4]]
    let names = [["a"], ["b"]]
    let ps = [P { x: 1 }]
    let rs = [Role.Admin]
    let same = Role.Admin == Role.Guest
    let n = 3
    match n { 3 => n _ => n }
}
`
	if d := checkSrc(t, okSrc); d.HasErrors() {
		t.Fatalf("supported type combinations were wrongly rejected: %+v", d.All())
	}
}
