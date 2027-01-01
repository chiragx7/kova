# Kova

[![CI](https://github.com/chiragx7/kova/actions/workflows/ci.yml/badge.svg)](https://github.com/chiragx7/kova/actions/workflows/ci.yml)
![Target](https://img.shields.io/badge/target-native%20C11%20%2B%20GCC-blue)
![Status](https://img.shields.io/badge/version-v0.7.1-brightgreen)

**A fast, simple, natively compiled programming language with built-in zero-trust permissions.**

> **The core idea:** Just like phone apps ask for camera or internet access, every function and third-party package in Kova starts with **zero permissions**. If a library tries to touch your files, secrets, or network without explicit permission, **your code will not even compile**.

---

## 🔒 Why Kova? (The USP)

In Python, JavaScript, Go, or Rust, installing a tiny formatting library secretly gives that library full access to your disk, `.env` secrets, and the internet. Supply-chain attacks and untrusted AI-generated code abuse this every day.

**Kova solves this inside the language itself:**

* **Pure by default:** Every function and imported package starts with **zero permissions** — only math and logic.
* **Explicit `needs` permissions:** Network (`net("host")`), files (`fs.read("dir")`, `fs.write("dir")`), secrets (`env("KEY")`), `clock`, and `console` must be declared up front.
* **Host-controlled dependencies:** Your project's `kova.toml` caps every dependency. Even if a hacked package edits its own `kova.toml` to ask for `net(*)`, **your host ceiling blocks it**.
* **Fast native speed:** Compiles `.kova` files to **C11 + GCC** with **no garbage collector**, scoped slab arenas, and zero container/VM overhead.
* **Easy to learn:** Clean curly-brace syntax, **no semicolons**, **no `null`**, and **no Rust lifetime headaches**.

---

## ⚡ Quick Example

### 1. Everyday pure code (zero permissions)

```kova
fn calculate_total(price: Int, fee: Int) -> Int {
    return price + fee
}
```

### 2. Scoped permissions with `needs`

```kova
fn charge(url: String) -> Result<String, String>
    needs env("PAYMENT_API_KEY")
    needs net("api.stripe.com")
{
    let key = env.get("PAYMENT_API_KEY")?
    return net.post(url, key)
}
```

### 3. Blocked supply-chain attack (caught at compile time)

If a third-party package declared as `permissions = []` tries to secretly steal your key:

```text
SECURITY ERROR [E402] in examples/attack_blocked.kova:4:5
  4 |     needs env("STRIPE_SECRET")
    |     ^^^^^^^^^^^^^^^^^^^^^^^^^^
  Permission denied: function `format_price` requests `env("STRIPE_SECRET")`, which exceeds package `fast_price_formatter` manifest permissions.
  Hint: Allowed permissions for package `fast_price_formatter`: NONE
```

---

## 🛡️ Built-In Safety Guarantees

| Layer | How Kova Protects You |
| :--- | :--- |
| **Supply Chain** | Compile-time `needs` verification + host `[dependencies]` ceilings in `kova.toml` + `kovac audit` |
| **Network / SSRF** | Pre-DNS host checks, **TLS 1.2+** cert & hostname verification, no auto-redirects, anti-CRLF & space smuggling |
| **Filesystem** | Linux kernel `openat2(RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS)` — blocks `../` traversal and symlink escapes |
| **Memory & Math** | Bounds-checked `List<T>`, overflow-checked 64-bit math, value semantics (deep clone), scoped slab arena |
| **Null & Errors** | No `null`, built-in `Option<T>` / `Result<T, E>` with `?`, exhaustive `match`, anti-DoS execution fuel for loops and function calls |

---

## 🚀 Quick Start

**Requirements (Linux):** Go 1.22+, `gcc`, and `libssl-dev`.

```bash
# 1. Build the compiler
go build -o ./kovac ./cmd/kovac

# 2. Run an example (with AddressSanitizer + UBSan)
APP_ENV=production ./kovac run examples/safe_app.kova --sanitize

# 3. Build a standalone native binary
./kovac build examples/safe_app.kova -o safe_app
APP_ENV=production ./safe_app
```

### 🔍 Audit every package before you run it

```bash
./kovac audit examples/multi_pkg/main.kova
```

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

### 🛑 Try the blocked attack demo

```bash
./kovac run examples/attack_blocked.kova --manifest examples/attack_manifest.toml
```

---

## 📦 Multi-Package Sandboxing (`kova.toml`)

Put local packages in `packages/<name>/lib.kova` with their own `kova.toml`. In your app's root `kova.toml`, cap what each dependency is allowed to touch:

```toml
name = "billing_app"
permissions = ["console", "env(APP_ENV)"]

[dependencies]
fast_math = []
env_reader = ["env(APP_ENV)"]
```

* Only `pub fn` functions are visible to importers.
* Any dependency without a `kova.toml` (or unlisted under `[dependencies]`) gets **zero permissions**.
* The effective limit is always the **strict intersection** of the package manifest and your host `[dependencies]` entry.
* Unknown keys in `kova.toml` fail the build so a typo can never weaken security.

---

## 📊 Benchmarks (Kova vs Go vs Python)

All four benchmarks run the same algorithm in **Kova** (`gcc 13.3.0 -O2`), **Go** (`go 1.22.2`), and **Python** (`3.12.3`) on Linux `x86_64`, using idiomatic code in each language. The runner asserts **100% identical output** across all three languages and reports the median of 3 runs after 1 warmup, plus Peak RSS via `/usr/bin/time`. Kova runs with **all safety checks enabled**.

| Benchmark | Kova | Go 1.22 | Python 3.12 | Kova RSS | Go RSS | Python RSS |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Mandelbrot 1000x1000, 200 iters (pure FP) | **105.4 ms** | 108.9 ms | 4,500.9 ms | 1.6 MB | **1.5 MB** | 10.1 MB |
| Sieve + prime gaps (10,000,000) | **68.0 ms** | 74.2 ms | 1,324.8 ms | 33.5 MB | **11.2 MB** | 86.5 MB |
| Hash map telemetry (2,000,000 events) | **68.0 ms** | 155.0 ms | 1,036.5 ms | 7.5 MB | **4.4 MB** | 16.7 MB |
| JSON API pipeline (100,000 cycles)* | **104.2 ms** | 423.2 ms | 568.9 ms | **1.6 MB** | 7.2 MB | 11.0 MB |

*\*Honest caveats: Kova's `json.decode_object` currently parses flat `Map<String, String>` objects (while Go/Python support arbitrary nested JSON). On the sieve, Go and Python pre-allocate 10M elements up front while Kova grows its list dynamically from empty.*

Reproduce on your own machine:

```bash
python3 benchmarks/run_benchmarks.py
```

---

## 🧪 Testing & Fuzzing

```bash
# Run all unit, security, multi-package, HTTPS/TLS, red-team E2E & sanitizer tests
go test -race ./...

# Run lexer & parser fuzzers
go test -fuzz=FuzzLexer -fuzztime=5s ./internal/lexer
go test -fuzz=FuzzParser -fuzztime=5s ./internal/parser
```

---

## 📁 Project Structure

```text
cmd/kovac/            CLI entry point (run, build, audit)
internal/diag/        Compiler diagnostics with file, line, column, and hints
internal/lexer/       UTF-8 tokenizer
internal/ast/         AST node definitions
internal/parser/      Recursive-descent + Pratt expression parser
internal/types/       Type checker, immutability, Option/Result, exhaustive match
internal/perms/       Permission verifier & kova.toml manifest parser
internal/pkgloader/   Multi-file import loader & host dependency ceilings
internal/codegen/     C11 code generator, slab arena & runtime safety guards
internal/e2e/         Full-stack end-to-end & red-team security tests
benchmarks/           Reproducible Kova vs Go vs Python benchmark suite
examples/             Sample .kova programs & multi-package demo
```

---

## 🗺️ Status & Roadmap

**Implemented (v0.1 – v0.7):**
* Core language, `struct`, `enum` with payloads, `List<T>`, `Map<K, V>`, `Option<T>`, `Result<T, E>`, `match`, `?`
* Pure standard library: `str` utilities and `json` (`encode_map`, `decode_object` with duplicate-key protection, `get_string`)
* Compile-time + runtime permission enforcement (`console`, `clock`, `env`, `fs.read`, `fs.write`, `net`)
* Multi-package `import` with host `[dependencies]` ceilings and `kovac audit`
* Real HTTP/1.1 & HTTPS (TLS 1.2+) client with host-scope, SSRF, redirect, and cert checks
* Linux `openat2` file sandboxing, scoped bump-pointer slab arena, deep cloning, and execution fuel for loops and function calls

**Next up:**
* VS Code syntax highlighting extension & LSP for `.kova` files
* Nested JSON support & expanded standard library
