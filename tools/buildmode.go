package main

import (
	"fmt"
	"strings"
)

// BuildPolicy encapsulates both secret handling policy and the TinyGo WASM build mode.
// Secret requirements and WASM build tags are kept distinct so Cloudflare Pages Preview
// deployments build strict (!dev) WASM binaries with dummy defaults rather than shipping
// dev-host bypass logic to public edge URLs.
type BuildPolicy struct {
	RequireSecrets bool
	ForbidSecrets  bool
	WasmMode       string // "prod" or "dev"
}

func cleanEnvValue(raw string) string {
	v := strings.TrimSpace(raw)
	v = strings.TrimSpace(strings.Trim(v, `"'`))
	return v
}

func parseBoolEnv(key, raw string) (bool, error) {
	switch strings.ToLower(cleanEnvValue(raw)) {
	case "", "0", "false", "no", "off":
		return false, nil
	case "1", "true", "yes", "on":
		return true, nil
	default:
		return false, fmt.Errorf("invalid boolean value for %s: %q", key, raw)
	}
}

func isEnvEnabled(raw string) bool {
	switch strings.ToLower(cleanEnvValue(raw)) {
	case "", "0", "false", "no", "off":
		return false
	default:
		return true
	}
}

func resolveBuildPolicy(getenv func(string) string) (BuildPolicy, error) {
	devFlag, err := parseBoolEnv("DEV_BUILD", getenv("DEV_BUILD"))
	if err != nil {
		return BuildPolicy{}, err
	}
	prodFlag, err := parseBoolEnv("PRODUCTION", getenv("PRODUCTION"))
	if err != nil {
		return BuildPolicy{}, err
	}
	strictSeedsFlag, err := parseBoolEnv("STRICT_SEEDS", getenv("STRICT_SEEDS"))
	if err != nil {
		return BuildPolicy{}, err
	}

	isCFPages := isEnvEnabled(getenv("CF_PAGES"))
	branch := strings.TrimSpace(getenv("CF_PAGES_BRANCH"))
	isCFPagesPreview := isCFPages && branch != "" && branch != "main"
	isCFPagesProd := isCFPages && !isCFPagesPreview

	ciEnabled := isEnvEnabled(getenv("CI"))
	ghActionsEnabled := isEnvEnabled(getenv("GITHUB_ACTIONS"))

	requireSecrets := isCFPagesProd || prodFlag || strictSeedsFlag || (ciEnabled && !ghActionsEnabled && !isCFPages)
	forbidSecrets := isCFPagesPreview || devFlag

	if requireSecrets && forbidSecrets {
		return BuildPolicy{}, fmt.Errorf(
			"conflicting build policy: cannot combine production secret requirements with dev/preview mode (CF_PAGES=%q, CF_PAGES_BRANCH=%q, DEV_BUILD=%q, PRODUCTION=%q, STRICT_SEEDS=%q)",
			getenv("CF_PAGES"), branch, getenv("DEV_BUILD"), getenv("PRODUCTION"), getenv("STRICT_SEEDS"),
		)
	}

	wasmMode := "prod"
	if devFlag {
		wasmMode = "dev"
	}

	return BuildPolicy{
		RequireSecrets: requireSecrets,
		ForbidSecrets:  forbidSecrets,
		WasmMode:       wasmMode,
	}, nil
}
