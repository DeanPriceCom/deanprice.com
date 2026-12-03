package main

import (
	"os"
	"path/filepath"
	"testing"
)

func syntheticWasm(payload string) []byte {
	header := []byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00}
	return append(header, []byte(payload)...)
}

func TestVerifyWasmBytesBuildMode(t *testing.T) {
	t.Run("prod_accepts_clean_wasm", func(t *testing.T) {
		if err := verifyWasmBytesBuildMode(syntheticWasm("deanprice.com"), "prod"); err != nil {
			t.Fatalf("expected clean prod wasm to pass, got: %v", err)
		}
	})

	t.Run("prod_rejects_every_dev_marker", func(t *testing.T) {
		markers := []string{"localhost", "127.0.0.1", ".local", ".lan", ".ts.net"}
		for _, m := range markers {
			t.Run(m, func(t *testing.T) {
				if err := verifyWasmBytesBuildMode(syntheticWasm("data:"+m+":end"), "prod"); err == nil {
					t.Errorf("expected prod mode to reject dev marker %q", m)
				}
			})
		}
	})

	t.Run("dev_requires_localhost_marker", func(t *testing.T) {
		if err := verifyWasmBytesBuildMode(syntheticWasm("localhost"), "dev"); err != nil {
			t.Fatalf("expected dev wasm with localhost to pass, got: %v", err)
		}
		if err := verifyWasmBytesBuildMode(syntheticWasm("deanprice.com"), "dev"); err == nil {
			t.Errorf("expected dev mode to reject prod wasm missing localhost")
		}
	})

	t.Run("rejects_empty_truncated_and_non_wasm_bytes", func(t *testing.T) {
		badInputs := []struct {
			name string
			data []byte
		}{
			{"empty", []byte{}},
			{"truncated_magic", []byte{0x00, 'a', 's', 'm'}},
			{"plain_text", []byte("not a wasm file at all")},
			{"plain_text_with_localhost", []byte("localhost not a wasm binary")},
		}
		for _, mode := range []string{"prod", "dev"} {
			for _, tc := range badInputs {
				t.Run(mode+"_"+tc.name, func(t *testing.T) {
					if err := verifyWasmBytesBuildMode(tc.data, mode); err == nil {
						t.Errorf("expected %s mode to reject %s input", mode, tc.name)
					}
				})
			}
		}
	})

	t.Run("rejects_unknown_mode", func(t *testing.T) {
		for _, mode := range []string{"", "staging", "preview"} {
			if err := verifyWasmBytesBuildMode(syntheticWasm("deanprice.com"), mode); err == nil {
				t.Errorf("expected unknown mode %q to fail", mode)
			}
		}
	})
}

func TestVerifyWasmBuildModeFile(t *testing.T) {
	dir := t.TempDir()
	prodPath := filepath.Join(dir, "prod.wasm")
	if err := os.WriteFile(prodPath, syntheticWasm("deanprice.com"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := verifyWasmBuildMode(prodPath, "prod"); err != nil {
		t.Fatalf("verifyWasmBuildMode(prod) failed: %v", err)
	}
	if err := verifyWasmBuildMode(prodPath, "dev"); err == nil {
		t.Errorf("verifyWasmBuildMode(prod file as dev) expected error, got nil")
	}
	if err := verifyWasmBuildMode(filepath.Join(dir, "missing.wasm"), "prod"); err == nil {
		t.Errorf("verifyWasmBuildMode(missing) expected error, got nil")
	}
}
