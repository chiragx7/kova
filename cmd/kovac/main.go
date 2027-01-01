package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"kova/internal/codegen"
	"kova/internal/diag"
	"kova/internal/pkgloader"
)

func pathsReferToSameFile(inputPath, outputPath string) (bool, error) {
	absInput, err := filepath.Abs(inputPath)
	if err != nil {
		return false, err
	}
	absOutput, err := filepath.Abs(outputPath)
	if err != nil {
		return false, err
	}
	if absInput == absOutput {
		return true, nil
	}

	inputInfo, err := os.Stat(absInput)
	if err != nil {
		return false, err
	}
	outputInfo, err := os.Stat(absOutput)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return os.SameFile(inputInfo, outputInfo), nil
}

func main() {
	if len(os.Args) < 3 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	filePath := os.Args[2]
	manifestPath := ""
	outPath := ""
	sanitize := false

	for i := 3; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "--manifest":
			if i+1 >= len(os.Args) {
				fmt.Fprintln(os.Stderr, "Error: --manifest requires a file path argument")
				os.Exit(1)
			}
			i++
			manifestPath = os.Args[i]
		case "-o":
			if i+1 >= len(os.Args) {
				fmt.Fprintln(os.Stderr, "Error: -o requires an output path argument")
				os.Exit(1)
			}
			i++
			outPath = os.Args[i]
		case "--sanitize":
			sanitize = true
		default:
			fmt.Fprintf(os.Stderr, "Error: unknown argument or flag %q\n", os.Args[i])
			printUsage()
			os.Exit(1)
		}
	}

	var diags diag.Bag
	bundle := pkgloader.Load(filePath, manifestPath, &diags)
	if diags.HasErrors() || bundle == nil || bundle.Root == nil {
		printDiags(&diags, bundle)
		os.Exit(1)
	}

	switch cmd {
	case "audit":
		fmt.Printf("Kova Security Audit: %s\n", filePath)
		fmt.Println(strings.Repeat("=", 56))
		for _, dep := range bundle.Packages {
			fmt.Printf("Package: %s (%s)\n", dep.Name, dep.FilePath)
			printPkgAudit(dep)
		}
		fmt.Printf("Root: %s\n", bundle.Root.FilePath)
		printPkgAudit(bundle.Root)
		return

	case "build", "run":
		if bundle.Root.TypeInfo.Functions["main"] == nil {
			fmt.Fprintf(os.Stderr, "ERROR in %s: missing entry point `fn main()`.\n", filePath)
			os.Exit(1)
		}
		cSrc, err := codegen.GenerateBundleC11(bundle)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Codegen error: %v\n", err)
			os.Exit(1)
		}

		tmpDir, err := os.MkdirTemp("", "kovac-*")
		if err != nil {
			fmt.Fprintf(os.Stderr, "Temp dir error: %v\n", err)
			os.Exit(1)
		}
		defer os.RemoveAll(tmpDir)

		cFile := filepath.Join(tmpDir, "main.c")
		if err := os.WriteFile(cFile, []byte(cSrc), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "Write C error: %v\n", err)
			os.Exit(1)
		}

		binPath := outPath
		if binPath == "" {
			if cmd == "build" {
				base := filepath.Base(filePath)
				ext := filepath.Ext(base)
				if ext == "" {
					// Never default output name to the same path as an extensionless source file!
					binPath = base + ".bin"
				} else {
					binPath = strings.TrimSuffix(base, ext)
				}
			} else {
				binPath = filepath.Join(tmpDir, "kova_app")
			}
		}

		// Refuse to overwrite the input source, including through symlink or hardlink aliases.
		sameFile, err := pathsReferToSameFile(filePath, binPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: unable to verify output path: %v\n", err)
			os.Exit(1)
		}
		if sameFile {
			fmt.Fprintf(os.Stderr, "Error: refusing to overwrite input source file %q (specify a different output path with -o).\n", filePath)
			os.Exit(1)
		}

		// Defense in depth: type-confusion warnings (int<->pointer, incompatible pointers, implicit decls,
		// missing returns) are ALWAYS fatal, so a checker gap can never silently compile into unsafe C.
		safetyErrs := []string{"-Werror=int-conversion", "-Werror=incompatible-pointer-types", "-Werror=int-to-pointer-cast", "-Werror=pointer-to-int-cast", "-Werror=implicit-function-declaration", "-Werror=return-type"}
		gccArgs := append([]string{"-std=c11", "-O2", "-Wno-unused-variable", "-Wno-unused-parameter", "-Wno-tautological-compare", "-Wno-infinite-recursion"}, safetyErrs...)
		if sanitize {
			gccArgs = append([]string{"-std=c11", "-fsanitize=address,undefined", "-O1", "-Wno-unused-variable", "-Wno-unused-parameter", "-Wno-tautological-compare", "-Wno-infinite-recursion"}, safetyErrs...)
		}
		gccArgs = append(gccArgs, cFile, "-o", binPath, "-lssl", "-lcrypto")

		gccCmd := exec.Command("gcc", gccArgs...)
		if out, err := gccCmd.CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "C backend (gcc) failed:\n%s\n", string(out))
			os.Exit(1)
		}

		if cmd == "build" {
			fmt.Printf("Built native binary: %s\n", binPath)
			return
		}

		runCmd := exec.Command(binPath)
		runCmd.Stdout = os.Stdout
		runCmd.Stderr = os.Stderr
		runCmd.Stdin = os.Stdin
		if err := runCmd.Run(); err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				os.Exit(ee.ExitCode())
			}
			fmt.Fprintf(os.Stderr, "Run error: %v\n", err)
			os.Exit(1)
		}

	default:
		printUsage()
		os.Exit(1)
	}
}

func printPkgAudit(pkg *pkgloader.LoadedPkg) {
	for _, entry := range pkg.PermResult.Audit {
		if len(entry.Permissions) == 0 {
			fmt.Printf("  fn %-24s -> PURE (no permissions)\n", entry.Function)
		} else {
			var ps []string
			for _, p := range entry.Permissions {
				ps = append(ps, p.String())
			}
			fmt.Printf("  fn %-24s -> %s\n", entry.Function, strings.Join(ps, ", "))
		}
	}
}

func printDiags(diags *diag.Bag, bundle *pkgloader.Bundle) {
	for _, d := range diags.All() {
		src := ""
		if bundle != nil && bundle.Sources != nil {
			src = bundle.Sources[d.Span.File]
		}
		fmt.Fprintln(os.Stderr, d.Format(src))
		fmt.Fprintln(os.Stderr)
	}
}

func printUsage() {
	fmt.Println("Kova Compiler (kovac v0.7.1) — Zero-Trust Native Programming Language")
	fmt.Println("Usage:")
	fmt.Println("  kovac run   <file.kova> [--manifest kova.toml] [--sanitize]")
	fmt.Println("  kovac build <file.kova> [-o output] [--manifest kova.toml] [--sanitize]")
	fmt.Println("  kovac audit <file.kova> [--manifest kova.toml]")
}
