# Kova

Kova is a small, statically typed programming language that compiles to native binaries via C11 and GCC.

The main idea behind Kova is simple: **code should not be able to touch your files, environment variables, or the internet unless you explicitly allow it.**

In most languages, installing a tiny formatting library gives that library full access to your disk, secrets, and network. Kova puts permissions directly into the language and package manifest (`kova.toml`). If a function or dependency tries to do something it was not given permission for, the compiler refuses to build it.

---

## Quick Example

A normal function in Kova has zero permissions. It can only run logic and math:

```kova
fn calculate_total(price: Int, fee: Int) -> Int {
    return price + fee
}
```

If a function needs to read an environment variable, print to the terminal, or call an API, it has to declare that with `needs`:

```kova
fn charge(url: String) -> Result<String, String>
    needs env("PAYMENT_API_KEY")
    needs net("api.stripe.com")
{
    let key = env.get("PAYMENT_API_KEY")?
    return net.post(url, key)
}
```

If a third-party package declared as `permissions = []` in `kova.toml` tries to sneak in `env.get(...)` or `net.post(...)`, the build stops before anything runs:

```text
SECURITY ERROR [E402] in examples/attack_blocked.kova:4:5
  4 |     needs env("STRIPE_SECRET")
    |     ^^^^^^^^^^^^^^^^^^^^^^^^^^
  Permission denied: function `format_price` requests `env("STRIPE_SECRET")`, which exceeds package `fast_price_formatter` manifest permissions.
  Hint: Allowed permissions for package `fast_price_formatter`: NONE
```

---

## Main Features

- **Permission-locked functions and packages:** Every function starts pure. Side effects (`console`, `clock`, `env("KEY")`, `net("host")`, `fs.read("dir")`, `fs.write("dir")`) must be declared and are checked at compile time and again at runtime.
- **Host dependency ceilings:** Your project's `kova.toml` controls the maximum permissions each imported package is allowed to have. Even if a dependency edits its own `kova.toml` to ask for more access, your host ceiling blocks it.
- **Native speed, no garbage collector:** Compiles `.kova` files to C11 and builds a native binary with GCC. Allocations use a deterministic arena freed cleanly on exit.
- **Simple syntax, no `null`:** Curly braces, no semicolons, immutable variables by default (`let` vs `let mut`), `Option<T>` / `Result<T, E>` with `?`, and exhaustive `match` checks.
- **Memory and runtime guards:** Bounds-checked `List<T>`, overflow-checked integers, value semantics with deep cloning for lists and structs, Linux `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` for file access, TLS 1.2+ certificate and hostname verification for `https://`, and a loop step limit to stop infinite-loop hangs.

---

## Requirements

To build and run Kova on Linux:

- Go 1.22+
- GCC (`gcc`)
- OpenSSL development headers (`libssl-dev`)

---

## Getting Started

Build the compiler (`kovac`):

```bash
go build -o ./kovac ./cmd/kovac
```

### Run an example

```bash
APP_ENV=production ./kovac run examples/safe_app.kova
```

You can also run with AddressSanitizer and UndefinedBehaviorSanitizer turned on:

```bash
APP_ENV=production ./kovac run examples/safe_app.kova --sanitize
```

### Audit permissions before running

`kovac audit` prints every function across your app and its imported packages along with the exact permissions each one uses:

```bash
./kovac audit examples/multi_pkg/main.kova
```

Output:

```text
Kova Security Audit: examples/multi_pkg/main.kova
========================================================
Package: fast_math (examples/multi_pkg/packages/fast_math/lib.kova)
  fn calc_percent             -> PURE (no permissions)
  fn apply_tax                -> PURE (no permissions)
Package: env_reader (examples/multi_pkg/packages/env_reader/lib.kova)
  fn current_env              -> env("APP_ENV")
Root: examples/multi_pkg/main.kova
  fn main                     -> env("APP_ENV"), console
```

### Build a standalone native binary

```bash
./kovac build examples/safe_app.kova -o safe_app
APP_ENV=production ./safe_app
```

### See a blocked supply-chain attack

```bash
./kovac run examples/attack_blocked.kova --manifest examples/attack_manifest.toml
```

---

## Multi-Package Projects and `kova.toml`

Place local packages under `packages/<name>/lib.kova` with their own `kova.toml`. In your root `kova.toml`, list what your app needs and cap what each dependency can use:

```toml
name = "billing_app"
permissions = ["console", "env(APP_ENV)"]

[dependencies]
fast_math = []
env_reader = ["env(APP_ENV)"]
```

Rules for dependencies:
- Only `pub fn` functions are visible to callers.
- Any dependency missing a `kova.toml` (or not listed under `[dependencies]`) gets zero permissions.
- The effective permission limit is always the strict intersection of the package manifest and the host `[dependencies]` entry.
- Unknown keys in `kova.toml` fail the build so a typo can never silently weaken a rule.

---

## Running the Test Suite

Run all unit, security, CLI, multi-package, HTTP/HTTPS, and sanitizer tests:

```bash
go test -race ./...
```

Run the lexer and parser fuzzers:

```bash
go test -fuzz=FuzzLexer -fuzztime=5s ./internal/lexer
go test -fuzz=FuzzParser -fuzztime=5s ./internal/parser
```

---

## Benchmarks

All four benchmarks run the same algorithm in Kova (`gcc 13.3.0 -O2`), Go (`go 1.22.2`), and Python (`3.12.3`) on Linux `x86_64`, using idiomatic code in each language (for example, pre-allocated slices/lists in Go and Python for the sieve) and workloads long enough to amortize process startup. The runner verifies identical stdout across all three languages and reports the median of 3 runs after 1 warmup. Kova runs with bounds checks, integer overflow checks, duplicate-key JSON checks, and loop fuel enabled.

| Benchmark | Kova | Go 1.22 | Python 3.12 | Kova RSS | Go RSS | Python RSS |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Mandelbrot 1000x1000, 200 max iters (pure FP) | **105.4 ms** | 108.9 ms | 4500.9 ms | 1.6 MB | **1.5 MB** | 10.1 MB |
| Sieve + prime gap analytics (10,000,000) | **68.0 ms** | 74.2 ms | 1324.8 ms | 33.5 MB | **11.2 MB** | 86.5 MB |
| Hash map telemetry aggregator (2,000,000 events) | **68.0 ms** | 155.0 ms | 1036.5 ms | 7.5 MB | **4.4 MB** | 16.7 MB |
| JSON API pipeline (100,000 cycles)* | **104.2 ms** | 423.2 ms | 568.9 ms | **1.6 MB** | 7.2 MB | 11.0 MB |

*\*Note on the JSON benchmark: Kova's `json.decode_object` currently parses flat `Map<String, String>` objects, while Go's `encoding/json` and Python's `json` support arbitrary nested JSON. On the sieve, Go and Python pre-allocate 10M elements up front while Kova grows its list dynamically from empty.*

Run them yourself:

```bash
python3 benchmarks/run_benchmarks.py
```

---

## Project Layout

```text
cmd/kovac/            CLI entry point (run, build, audit)
internal/diag/        Error formatting with file, line, column, and hints
internal/lexer/       UTF-8 tokenizer
internal/ast/         AST node definitions
internal/parser/      Recursive-descent + Pratt expression parser
internal/types/       Type checker, immutability, Option/Result, exhaustive match
internal/perms/       Permission verifier and kova.toml manifest parser
internal/pkgloader/   Multi-file import loader and dependency ceiling enforcement
internal/codegen/     C11 code generator and runtime safety guards
internal/e2e/         Full-stack end-to-end and red-team security tests
examples/             Sample .kova programs and multi-package demo
```

---

## Current Status & What's Next

Implemented so far (v0.1 – v0.7):
- Core language, types, `struct`, `enum` with payloads, `List<T>`, `Map<K, V>`, `Option<T>`, `Result<T, E>`, `match`, `?`
- Pure standard library modules: `str` (`contains`, `starts_with`, `ends_with`, `trim`, `to_upper`, `to_lower`, `from_int`, `to_int`) and `json` (`encode_map`, `decode_object`, `get_string`)
- Compile-time and runtime permission enforcement (`console`, `clock`, `env`, `fs.read`, `fs.write`, `net`)
- Multi-package `import` with host `[dependencies]` ceilings and `kovac audit`
- Real HTTP/1.1 and HTTPS (TLS 1.2+) client with host-scope, SSRF, redirect, and cert checks
- Kernel-level `openat2` file sandboxing on Linux, deep struct/list/map cloning, and loop fuel limits

Planned next:
- Editor syntax highlighting and LSP support for `.kova` files
