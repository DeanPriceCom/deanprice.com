package main

import "testing"

func mapGetenv(env map[string]string) func(string) string {
	return func(k string) string {
		return env[k]
	}
}

func TestResolveBuildPolicy(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		want    BuildPolicy
		wantErr bool
	}{
		{
			name: "local_default",
			env:  map[string]string{},
			want: BuildPolicy{RequireSecrets: false, ForbidSecrets: false, WasmMode: "prod"},
		},
		{
			name: "local_dev_build",
			env:  map[string]string{"DEV_BUILD": "1"},
			want: BuildPolicy{RequireSecrets: false, ForbidSecrets: true, WasmMode: "dev"},
		},
		{
			name: "local_dev_build_true_quoted",
			env:  map[string]string{"DEV_BUILD": ` "true" `},
			want: BuildPolicy{RequireSecrets: false, ForbidSecrets: true, WasmMode: "dev"},
		},
		{
			name: "local_production_zero_is_false",
			env:  map[string]string{"PRODUCTION": "0", "STRICT_SEEDS": "false", "DEV_BUILD": "off"},
			want: BuildPolicy{RequireSecrets: false, ForbidSecrets: false, WasmMode: "prod"},
		},
		{
			name: "github_actions_ci",
			env:  map[string]string{"CI": "true", "GITHUB_ACTIONS": "true"},
			want: BuildPolicy{RequireSecrets: false, ForbidSecrets: false, WasmMode: "prod"},
		},
		{
			name: "github_actions_ci_with_dev_build",
			env:  map[string]string{"CI": "true", "GITHUB_ACTIONS": "true", "DEV_BUILD": "1"},
			want: BuildPolicy{RequireSecrets: false, ForbidSecrets: true, WasmMode: "dev"},
		},
		{
			name: "generic_non_github_ci",
			env:  map[string]string{"CI": "1"},
			want: BuildPolicy{RequireSecrets: true, ForbidSecrets: false, WasmMode: "prod"},
		},
		{
			name: "generic_ci_custom_runner_string",
			env:  map[string]string{"CI": "jenkins"},
			want: BuildPolicy{RequireSecrets: true, ForbidSecrets: false, WasmMode: "prod"},
		},
		{
			name: "cf_pages_production_main",
			env:  map[string]string{"CF_PAGES": "1", "CI": "1", "CF_PAGES_BRANCH": "main"},
			want: BuildPolicy{RequireSecrets: true, ForbidSecrets: false, WasmMode: "prod"},
		},
		{
			name: "cf_pages_production_empty_branch",
			env:  map[string]string{"CF_PAGES": "1", "CI": "1"},
			want: BuildPolicy{RequireSecrets: true, ForbidSecrets: false, WasmMode: "prod"},
		},
		{
			name: "cf_pages_preview_branch_builds_prod_wasm_without_secrets",
			env:  map[string]string{"CF_PAGES": "1", "CI": "1", "CF_PAGES_BRANCH": "feat-preview"},
			want: BuildPolicy{RequireSecrets: false, ForbidSecrets: true, WasmMode: "prod"},
		},
		{
			name: "cf_pages_preview_branch_with_explicit_dev_build",
			env:  map[string]string{"CF_PAGES": "1", "CI": "1", "CF_PAGES_BRANCH": "feat-preview", "DEV_BUILD": "1"},
			want: BuildPolicy{RequireSecrets: false, ForbidSecrets: true, WasmMode: "dev"},
		},
		{
			name:    "conflict_production_and_dev_build",
			env:     map[string]string{"PRODUCTION": "1", "DEV_BUILD": "1"},
			wantErr: true,
		},
		{
			name:    "conflict_strict_seeds_and_dev_build",
			env:     map[string]string{"STRICT_SEEDS": "true", "DEV_BUILD": "1"},
			wantErr: true,
		},
		{
			name:    "conflict_cf_pages_main_and_dev_build",
			env:     map[string]string{"CF_PAGES": "1", "CI": "1", "CF_PAGES_BRANCH": "main", "DEV_BUILD": "1"},
			wantErr: true,
		},
		{
			name:    "conflict_cf_pages_preview_and_production",
			env:     map[string]string{"CF_PAGES": "1", "CI": "1", "CF_PAGES_BRANCH": "feat-x", "PRODUCTION": "1"},
			wantErr: true,
		},
		{
			name:    "conflict_cf_pages_preview_and_strict_seeds",
			env:     map[string]string{"CF_PAGES": "1", "CI": "1", "CF_PAGES_BRANCH": "feat-x", "STRICT_SEEDS": "1"},
			wantErr: true,
		},
		{
			name:    "invalid_dev_build_typo",
			env:     map[string]string{"DEV_BUILD": "ture"},
			wantErr: true,
		},
		{
			name:    "invalid_production_typo",
			env:     map[string]string{"PRODUCTION": "maybe"},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveBuildPolicy(mapGetenv(tt.env))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("resolveBuildPolicy() succeeded with %+v, want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveBuildPolicy() unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("resolveBuildPolicy() = %+v, want %+v", got, tt.want)
			}
		})
	}
}
