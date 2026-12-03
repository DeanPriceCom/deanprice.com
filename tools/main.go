package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
)

var taskFlag = flag.String("task", "codegen", "Task to run: codegen/generate (run assets, data, headers), data, headers/csp (sync CSP headers), dist (assemble dist/), readme (update README.md wasm sizes), assets (sync .assets/ into index.html), buildmode (print prod or dev WASM build mode), verify-wasm (verify main.wasm matches prod/dev build mode), all (run all tasks)")

func main() {
	flag.Parse()
	task := strings.ToLower(strings.TrimSpace(*taskFlag))

	if task == "buildmode" {
		policy, err := resolveBuildPolicy(os.Getenv)
		if err != nil {
			log.Fatalf("task buildmode failed: %v", err)
		}
		fmt.Println(policy.WasmMode)
		return
	}

	if task == "verify-wasm" {
		policy, err := resolveBuildPolicy(os.Getenv)
		if err != nil {
			log.Fatalf("task verify-wasm failed: %v", err)
		}
		if err := verifyWasmBuildMode("main.wasm", policy.WasmMode); err != nil {
			log.Fatalf("task verify-wasm failed: %v", err)
		}
		fmt.Printf("Verified main.wasm matches %s build mode\n", policy.WasmMode)
		return
	}

	cfg := LoadConfigFromEnv()

	allTasks := []struct {
		name string
		fn   func() error
	}{
		{"assets", syncAssets},
		{"data", func() error { return generateData(cfg) }},
		{"headers", updateCSPHeaders},
		{"dist", assembleDist},
		{"readme", updateReadmeWasmSizes},
	}

	if task == "codegen" || task == "generate" {
		for _, t := range allTasks[:3] { // assets, data, headers
			if err := t.fn(); err != nil {
				log.Fatalf("task %s failed: %v", t.name, err)
			}
		}
		return
	}

	if task == "all" {
		for _, t := range allTasks {
			if err := t.fn(); err != nil {
				log.Fatalf("task %s failed: %v", t.name, err)
			}
		}
		return
	}

	if task == "csp" {
		task = "headers"
	}

	for _, t := range allTasks {
		if t.name == task {
			if err := t.fn(); err != nil {
				log.Fatalf("task %s failed: %v", t.name, err)
			}
			return
		}
	}

	log.Fatalf("unknown task %q. Valid options: codegen, generate, data, headers, csp, dist, readme, assets, buildmode, verify-wasm, all", task)
}
