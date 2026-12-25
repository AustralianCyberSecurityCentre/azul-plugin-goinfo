package main

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AustralianCyberSecurityCentre/azul-bedrock/v13/gosrc/plugin"
)

// Build a small Go ELF file, so the test doesn't depend on a downloaded sample.
func buildGoElf(t *testing.T) []byte {
	dir := t.TempDir()
	source := filepath.Join(dir, "main.go")
	err := os.WriteFile(source, []byte("package main\n\nfunc main() { println(\"hello\") }\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	binaryPath := filepath.Join(dir, "hello")
	cmd := exec.Command("go", "build", "-o", binaryPath, source)
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("failed to build the test file: %v\n%s", err, output)
	}
	content, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// Overwrite the address of a symbol in the symbol table of a 64 bit little endian ELF file.
func setElfSymbolValue(t *testing.T, content []byte, name string, value uint64) {
	file, err := elf.NewFile(bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	symbols, err := file.Symbols()
	if err != nil {
		t.Fatal(err)
	}
	for i, symbol := range symbols {
		if symbol.Name == name {
			// Symbols() leaves out the null symbol at index 0, and the value is 8 bytes into the entry.
			offset := file.Section(".symtab").Offset + uint64(i+1)*elf.Sym64Size + 8
			binary.LittleEndian.PutUint64(content[offset:], value)
			return
		}
	}
	t.Fatalf("symbol %s not found", name)
}

func runOnBytes(t *testing.T, content []byte) *plugin.TestJobResult {
	pr := plugin.NewPluginRunner(&GoInfoPlugin{})
	return pr.RunTest(t, &plugin.RunTestOptions{
		ContentFileBytes:            content,
		DisableUncartingContentFile: true,
	}, "Generated Go ELF file.")
}

// GoRE can open this file but panics later, when it uses the bad address to get the types.
func TestPanicAfterOpen(t *testing.T) {
	content := buildGoElf(t)
	result := runOnBytes(t, content)
	if result.Status != "completed" {
		t.Fatalf("unexpected result for the unmodified file: %s %s", result.Status, result.Message)
	}

	setElfSymbolValue(t, content, "runtime.firstmoduledata", 1)
	result = runOnBytes(t, content)
	if result.Status != "error-exception" || !strings.Contains(result.Message, "slice bounds out of range") {
		t.Fatalf("unexpected result for the modified file: %s %s", result.Status, result.Message)
	}
}
