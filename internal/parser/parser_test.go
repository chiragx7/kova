package parser

import (
	"strings"
	"testing"

	"kova/internal/ast"
	"kova/internal/diag"
	"kova/internal/lexer"
)

func TestParseCompleteProgram(t *testing.T) {
	src := `import fast_json
import std.net as http

pub struct Receipt {
    pub id: String,
    amount: Float
}

pub enum Status {
    Pending,
    Paid(String),
    Failed(String)
}

fn calculate_total(price: Float, tax_rate: Float) -> Float {
    let tax = price * tax_rate
    return price + tax
}

pub fn charge(mut amount: Float) -> Result<Receipt, String>
    needs net("api.stripe.com")
    needs env("STRIPE_KEY")
    needs fs.write("./logs")
    needs console
{
    let key = env.get("STRIPE_KEY")?
    if amount <= 0.0 {
        return Err("invalid amount")
    } else if amount > 10000.0 {
        amount = 10000.0
    } else {
        console.println("charging")
    }

    let items = [1, 2, 3]
    for item in items {
        if item == 2 {
            continue
        }
    }

    let status = Status::Paid("ok")
    match status {
        Status::Pending => console.println("pending")
        Status::Paid(msg) => {
            console.println(msg)
        }
        _ => console.println("other")
    }

    return Ok(Receipt { id: key, amount: amount })
}
`
	var diags diag.Bag
	prog := Parse("app.kova", src, &diags)
	if diags.HasErrors() {
		for _, d := range diags.All() {
			t.Errorf("unexpected parse error:\n%s", d.Format(src))
		}
		t.FailNow()
	}

	if len(prog.Imports) != 2 {
		t.Fatalf("expected 2 imports, got %d", len(prog.Imports))
	}
	if prog.Imports[1].Alias != "http" || strings.Join(prog.Imports[1].Path, ".") != "std.net" {
		t.Errorf("unexpected second import: %+v", prog.Imports[1])
	}
	if len(prog.Decls) != 4 {
		t.Fatalf("expected 4 declarations, got %d", len(prog.Decls))
	}

	chargeFn, ok := prog.Decls[3].(*ast.FnDecl)
	if !ok {
		t.Fatalf("expected FnDecl at index 3, got %T", prog.Decls[3])
	}
	if len(chargeFn.Permissions) != 4 {
		t.Fatalf("expected 4 permissions on charge, got %d", len(chargeFn.Permissions))
	}
	if chargeFn.Permissions[0].Kind != "net" || chargeFn.Permissions[0].Scope != "api.stripe.com" {
		t.Errorf("unexpected perm[0]: %+v", chargeFn.Permissions[0])
	}
	if chargeFn.Permissions[2].Kind != "fs.write" || chargeFn.Permissions[2].Scope != "./logs" {
		t.Errorf("unexpected perm[2]: %+v", chargeFn.Permissions[2])
	}
	if chargeFn.Permissions[3].Kind != "console" || chargeFn.Permissions[3].HasScope {
		t.Errorf("unexpected perm[3]: %+v", chargeFn.Permissions[3])
	}
}

func TestOperatorPrecedence(t *testing.T) {
	// 1 + 2 * 3 == 7 && !false || true
	// Expected tree: ((1 + (2 * 3)) == 7) && (!false) || true
	src := `fn f() -> Bool {
    return 1 + 2 * 3 == 7 && !false || true
}`
	var diags diag.Bag
	prog := Parse("prec.kova", src, &diags)
	if diags.HasErrors() {
		t.Fatalf("unexpected errors: %v", diags.All())
	}

	fn := prog.Decls[0].(*ast.FnDecl)
	ret := fn.Body.Stmts[0].(*ast.ReturnStmt)
	orExpr, ok := ret.Value.(*ast.BinaryExpr)
	if !ok || orExpr.Op != lexer.OR {
		t.Fatalf("expected top-level OR, got %#v", ret.Value)
	}
	andExpr, ok := orExpr.Left.(*ast.BinaryExpr)
	if !ok || andExpr.Op != lexer.AND {
		t.Fatalf("expected AND on left of OR, got %#v", orExpr.Left)
	}
	eqExpr, ok := andExpr.Left.(*ast.BinaryExpr)
	if !ok || eqExpr.Op != lexer.EQ {
		t.Fatalf("expected EQ on left of AND, got %#v", andExpr.Left)
	}
	addExpr, ok := eqExpr.Left.(*ast.BinaryExpr)
	if !ok || addExpr.Op != lexer.PLUS {
		t.Fatalf("expected PLUS on left of EQ, got %#v", eqExpr.Left)
	}
	mulExpr, ok := addExpr.Right.(*ast.BinaryExpr)
	if !ok || mulExpr.Op != lexer.STAR {
		t.Fatalf("expected STAR on right of PLUS, got %#v", addExpr.Right)
	}
}

func TestStructLitVsIfBlockDisambiguation(t *testing.T) {
	src := `fn test(flag: Bool) {
    if flag {
        let p = Point { x: 1, y: 2 }
    }
    while flag {
        break
    }
}`
	var diags diag.Bag
	prog := Parse("disambig.kova", src, &diags)
	if diags.HasErrors() {
		for _, d := range diags.All() {
			t.Errorf("%s", d.Format(src))
		}
		t.FailNow()
	}
	fn := prog.Decls[0].(*ast.FnDecl)
	if len(fn.Body.Stmts) != 2 {
		t.Fatalf("expected 2 stmts, got %d", len(fn.Body.Stmts))
	}
}

func TestMultiLineExpression(t *testing.T) {
	src := `fn sum() -> Int {
    let x = 1 +
        2 +
        3
    return x
}`
	var diags diag.Bag
	Parse("ml.kova", src, &diags)
	if diags.HasErrors() {
		t.Fatalf("unexpected error on multiline expr: %v", diags.All())
	}
}

func TestDeeplyNestedInputDoesNotCrash(t *testing.T) {
	src := "fn f() -> Int { return " + strings.Repeat("(", 300) + "1" + strings.Repeat(")", 300) + " }"
	var diags diag.Bag
	Parse("deep.kova", src, &diags)
	if !diags.HasErrors() {
		t.Fatalf("expected max nesting depth error")
	}
	found := false
	for _, d := range diags.All() {
		if d.Code == "E109" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected E109 diagnostic, got %+v", diags.All())
	}
}

func TestParserErrorRecovery(t *testing.T) {
	src := `fn broken( {
    let = 1
}
fn valid() -> Int {
    return 42
}
`
	var diags diag.Bag
	prog := Parse("rec.kova", src, &diags)
	if !diags.HasErrors() {
		t.Fatalf("expected syntax errors in broken function")
	}
	// Parser should recover and still parse `valid`
	foundValid := false
	for _, d := range prog.Decls {
		if fn, ok := d.(*ast.FnDecl); ok && fn.Name == "valid" {
			foundValid = true
		}
	}
	if !foundValid {
		t.Errorf("expected parser to recover and parse `valid` function")
	}
}

func FuzzParser(f *testing.F) {
	f.Add(`fn main() needs console { console.println("hello") }`)
	f.Add(`struct A { x: Int } enum B { X(Int), Y }`)
	f.Add(`fn f() { match x { Some(v) => v, None => 0 } }`)
	f.Add(`fn broken((((((`)
	f.Add(`needs net(*)`)

	f.Fuzz(func(t *testing.T, input string) {
		var diags diag.Bag
		_ = Parse("fuzz.kova", input, &diags)
	})
}
