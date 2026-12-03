package main

import (
	"bytes"
	"fmt"
	"os"
)

var devHostWasmMarkers = [][]byte{
	[]byte("localhost"),
	[]byte("127.0.0.1"),
	[]byte(".local"),
	[]byte(".lan"),
	[]byte(".ts.net"),
}

func findDevHostMarker(wasmBytes []byte) (string, bool) {
	for _, marker := range devHostWasmMarkers {
		if bytes.Contains(wasmBytes, marker) {
			return string(marker), true
		}
	}
	return "", false
}

// verifyWasmBytesBuildMode verifies that wasmBytes is a valid WebAssembly module
// whose compiled host allowlist matches the requested build mode ("prod" or "dev").
func verifyWasmBytesBuildMode(wasmBytes []byte, mode string) error {
	if len(wasmBytes) < 8 || !bytes.Equal(wasmBytes[:4], []byte{0x00, 'a', 's', 'm'}) {
		return fmt.Errorf("main.wasm is not a valid WebAssembly binary (len=%d)", len(wasmBytes))
	}

	switch mode {
	case "prod":
		if marker, found := findDevHostMarker(wasmBytes); found {
			return fmt.Errorf(
				"main.wasm contains dev-host marker %q (likely compiled with -tags dev); rebuild without --dev/DEV_BUILD=1 before running production dist/readme tasks, or set DEV_BUILD=1 when packaging a dev build",
				marker,
			)
		}
		return nil
	case "dev":
		if !bytes.Contains(wasmBytes, []byte("localhost")) {
			return fmt.Errorf(
				"main.wasm is missing expected -tags dev marker %q (likely compiled without -tags dev); rebuild with 'bash scripts/build.sh --dev' or '-tags dev'",
				"localhost",
			)
		}
		return nil
	default:
		return fmt.Errorf("unknown WASM build mode %q", mode)
	}
}

func verifyWasmBuildMode(wasmPath string, mode string) error {
	wasmBytes, err := os.ReadFile(wasmPath)
	if err != nil {
		return fmt.Errorf("failed to read %s: %w", wasmPath, err)
	}
	return verifyWasmBytesBuildMode(wasmBytes, mode)
}
