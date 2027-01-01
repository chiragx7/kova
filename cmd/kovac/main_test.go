package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func buildCLI(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "kovac")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to build kovac CLI: %v\n%s", err, string(out))
	}
	return bin
}

func TestCLIAuditRunBuildAndErrors(t *testing.T) {
	bin := buildCLI(t)
	rootDir := filepath.Join("..", "..")

	// 1. Audit safe_app.kova
	out, err := exec.Command(bin, "audit", filepath.Join(rootDir, "examples", "safe_app.kova")).CombinedOutput()
	if err != nil {
		t.Fatalf("kovac audit failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "PURE (no permissions)") || !strings.Contains(string(out), `env("APP_ENV")`) {
		t.Errorf("unexpected audit output:\n%s", string(out))
	}

	// 2. Run safe_app.kova with --sanitize
	runCmd := exec.Command(bin, "run", filepath.Join(rootDir, "examples", "safe_app.kova"), "--sanitize")
	runCmd.Env = append(os.Environ(), "APP_ENV=staging")
	out, err = runCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("kovac run failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "Final total: 90") || !strings.Contains(string(out), "staging") {
		t.Errorf("unexpected run output:\n%s", string(out))
	}

	// 3. Build native binary and execute it directly
	builtBin := filepath.Join(t.TempDir(), "safe_app_bin")
	out, err = exec.Command(bin, "build", filepath.Join(rootDir, "examples", "safe_app.kova"), "-o", builtBin).CombinedOutput()
	if err != nil {
		t.Fatalf("kovac build failed: %v\n%s", err, string(out))
	}
	runBuilt := exec.Command(builtBin)
	runBuilt.Env = append(os.Environ(), "APP_ENV=prod")
	out, err = runBuilt.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "Final total: 90") {
		t.Fatalf("built binary failed: %v\n%s", err, string(out))
	}

	// 4. Supply-chain attack must fail with E402 and non-zero exit code
	out, err = exec.Command(bin, "run",
		filepath.Join(rootDir, "examples", "attack_blocked.kova"),
		"--manifest", filepath.Join(rootDir, "examples", "attack_manifest.toml"),
	).CombinedOutput()
	if err == nil {
		t.Fatalf("SECURITY FAILURE: attack_blocked.kova should have failed!")
	}
	if !strings.Contains(string(out), "SECURITY ERROR [E402]") {
		t.Errorf("expected SECURITY ERROR [E402], got:\n%s", string(out))
	}

	// 5. Missing file returns clean non-zero error
	if _, err := exec.Command(bin, "run", "does_not_exist.kova").CombinedOutput(); err == nil {
		t.Errorf("expected error for missing file")
	}

	// 6. Missing args prints usage and exits non-zero
	if _, err := exec.Command(bin).CombinedOutput(); err == nil {
		t.Errorf("expected error when called with no arguments")
	}

	// 7. Multi-package audit & sanitized native run
	multiMain := filepath.Join(rootDir, "examples", "multi_pkg", "main.kova")
	out, err = exec.Command(bin, "audit", multiMain).CombinedOutput()
	if err != nil {
		t.Fatalf("multi_pkg audit failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "Package: fast_math") || !strings.Contains(string(out), "Package: env_reader") {
		t.Errorf("expected both packages in audit output, got:\n%s", string(out))
	}

	multiRun := exec.Command(bin, "run", multiMain, "--sanitize")
	multiRun.Env = append(os.Environ(), "APP_ENV=production")
	out, err = multiRun.CombinedOutput()
	if err != nil {
		t.Fatalf("multi_pkg run failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "Total with tax: 220") || !strings.Contains(string(out), "Env: production") {
		t.Errorf("unexpected multi_pkg output:\n%s", string(out))
	}

	// 8. M11: unknown CLI flag like --manifset must fail loudly (never silently ignored!)
	if out, err := exec.Command(bin, "run", filepath.Join(rootDir, "examples", "safe_app.kova"), "--manifset", "foo.toml").CombinedOutput(); err == nil {
		t.Fatalf("M11 FAILURE: unknown flag --manifset was silently ignored!\n%s", string(out))
	}
}


func TestRound3BuildNeverOverwritesSource(t *testing.T) {
	bin := buildCLI(t)
	tmp := t.TempDir()

	// 1. Extensionless source file: `kovac build app` must NOT overwrite `app` — writes `app.bin` instead
	extlessPath := filepath.Join(tmp, "app")
	src := "fn main() needs console {\n    console.println(\"SAFE_SOURCE\")\n}\n"
	if err := os.WriteFile(extlessPath, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
	buildCmd := exec.Command(bin, "build", "app")
	buildCmd.Dir = tmp
	out, err := buildCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("kovac build on extensionless file failed: %v\n%s", err, string(out))
	}
	afterSrc, err := os.ReadFile(extlessPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterSrc) != src {
		t.Fatalf("DATA LOSS: kovac build overwrote extensionless source file!")
	}
	binOut, err := exec.Command(extlessPath + ".bin").CombinedOutput()
	if err != nil || strings.TrimSpace(string(binOut)) != "SAFE_SOURCE" {
		t.Fatalf("expected app.bin to run and print SAFE_SOURCE, got err=%v out=%q", err, string(binOut))
	}

	// 2. Explicit `-o <same-file>` must be rejected and leave source file untouched
	kovaPath := filepath.Join(tmp, "hello.kova")
	if err := os.WriteFile(kovaPath, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
	out, err = exec.Command(bin, "build", kovaPath, "-o", kovaPath).CombinedOutput()
	if err == nil {
		t.Fatalf("expected kovac build -o <same-file> to fail, but it succeeded:\n%s", string(out))
	}
	if !strings.Contains(string(out), "refusing to overwrite input source file") {
		t.Errorf("expected clear overwrite refusal error, got:\n%s", string(out))
	}
	afterKova, err := os.ReadFile(kovaPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterKova) != src {
		t.Fatalf("DATA LOSS: kovac build -o <same-file> modified source file!")
	}
}

func TestRound4RunNeverOverwritesSource(t *testing.T) {
	bin := buildCLI(t)
	tmp := t.TempDir()
	sourcePath := filepath.Join(tmp, "run.kova")
	src := "fn main() needs console {\n    console.println(\"SAFE_SOURCE\")\n}\n"
	if err := os.WriteFile(sourcePath, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}

	for _, outputPath := range []string{sourcePath, filepath.Join(tmp, "source-hardlink.kova")} {
		if outputPath != sourcePath {
			if err := os.Link(sourcePath, outputPath); err != nil {
				t.Fatal(err)
			}
		}
		out, err := exec.Command(bin, "run", sourcePath, "-o", outputPath).CombinedOutput()
		if err == nil {
			t.Fatalf("expected kovac run -o same source file to fail, but it succeeded:\n%s", string(out))
		}
		if !strings.Contains(string(out), "refusing to overwrite input source file") {
			t.Errorf("expected clear overwrite refusal error, got:\n%s", string(out))
		}
		after, readErr := os.ReadFile(sourcePath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if string(after) != src {
			t.Fatalf("DATA LOSS: kovac run -o modified source through %q", outputPath)
		}
	}
}
