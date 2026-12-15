package clang

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompile(t *testing.T) {
	clangBin, ok := os.LookupEnv("CLANG")
	if !ok {
		clangBin = "/usr/bin/clang"
	}

	source := []byte(`int main() { return 0; }`)
	opts := Opts{
		Clang: clangBin,
	}

	t.Run("bare", func(t *testing.T) {
		elf, err := Compile(source, "test", opts)
		if err != nil {
			t.Fatalf("error: %v", err)
		}

		if len(elf) == 0 {
			t.Fatal("ELF empty")
		}
	})

	t.Run("res", func(t *testing.T) {
		res, err := CompileRes(source, "test", opts)
		if err != nil {
			t.Fatalf("error: %v", err)
		}

		if len(res.ELF) == 0 {
			t.Fatal("ELF empty")
		}
		if res.CPUTime == 0 {
			t.Fatal("CPUTime zero")
		}
	})

	t.Run("output_dir", func(t *testing.T) {
		opts := opts

		output := t.TempDir()
		opts.Output = output

		elf, err := Compile(source, "test", opts)
		if err != nil {
			t.Fatalf("error: %v", err)
		}

		if !bytes.Equal(source, mustReadFile(t, output, "test.c")) {
			t.Fatal("source doesn't match")
		}
		if !bytes.Equal(elf, mustReadFile(t, output, "test.elf")) {
			t.Fatal("Returned ELF and filesystem ELF are different")
		}
		if build := string(mustReadFile(t, output, "build")); !strings.Contains(build, "clang") {
			t.Fatalf("bad build script: %q", build)
		}
	})
}

func TestCompileResWithCPU(t *testing.T) {
	clangBin, ok := os.LookupEnv("CLANG")
	if !ok {
		clangBin = "/usr/bin/clang"
	}
	for _, cpu := range []string{"", "v1", "v3"} {
		t.Run(cpu, func(t *testing.T) {
			output := t.TempDir()
			res, err := CompileResWithCPU([]byte("int main() { return 0; }"), "test", Opts{Clang: clangBin, Output: output}, cpu)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.ELF) == 0 {
				t.Fatal("ELF empty")
			}
			for _, arg := range strings.Fields(string(mustReadFile(t, output, "build"))) {
				if strings.HasPrefix(arg, "-mcpu=") {
					if cpu == "" || arg != "-mcpu="+cpu {
						t.Fatalf("unexpected CPU flag: %s", arg)
					}
					return
				}
			}
			if cpu != "" {
				t.Fatalf("missing CPU flag for %s", cpu)
			}
		})
	}
}

func mustReadFile(tb testing.TB, dir string, file string) []byte {
	val, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		tb.Fatal(err)
	}
	return val
}
