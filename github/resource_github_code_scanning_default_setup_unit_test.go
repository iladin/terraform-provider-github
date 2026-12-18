package github

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-github/v92/github"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// newCodeScanningTestOwner builds an *Owner whose v3client talks to an
// httptest server instead of the real GitHub API.
func newCodeScanningTestOwner(t *testing.T, handler http.HandlerFunc) *Owner {
	t.Helper()

	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	baseURL := ts.URL + "/"
	client, err := github.NewClient(
		github.WithHTTPClient(ts.Client()),
		github.WithURLs(&baseURL, nil),
	)
	if err != nil {
		t.Fatalf("unable to create test client: %v", err)
	}

	return &Owner{
		name:           "octo-org",
		v3client:       client,
		IsOrganization: true,
	}
}

func TestUnitCodeScanningDefaultSetup_Get_parses_configuration(t *testing.T) {
	t.Parallel()

	var gotPath, gotMethod string
	owner := newCodeScanningTestOwner(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotMethod = r.Method
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"state": "configured",
			"languages": ["go", "python"],
			"query_suite": "extended",
			"threat_model": "remote_and_local",
			"updated_at": "2026-12-01T10:00:00Z",
			"schedule": "weekly"
		}`))
	})

	cfg, err := getCodeScanningDefaultSetupConfiguration(context.Background(), owner.v3client, "octo-org", "my-repo")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if gotMethod != http.MethodGet {
		t.Errorf("expected GET, got %s", gotMethod)
	}
	if gotPath != "/repos/octo-org/my-repo/code-scanning/default-setup" {
		t.Errorf("unexpected request path: %s", gotPath)
	}
	if cfg.State == nil || *cfg.State != "configured" {
		t.Errorf("unexpected state: %v", cfg.State)
	}
	if cfg.QuerySuite == nil || *cfg.QuerySuite != "extended" {
		t.Errorf("unexpected query_suite: %v", cfg.QuerySuite)
	}
	if cfg.ThreatModel == nil || *cfg.ThreatModel != "remote_and_local" {
		t.Errorf("unexpected threat_model: %v", cfg.ThreatModel)
	}
	if len(cfg.Languages) != 2 || cfg.Languages[0] != "go" || cfg.Languages[1] != "python" {
		t.Errorf("unexpected languages: %v", cfg.Languages)
	}
	if cfg.Schedule == nil || *cfg.Schedule != "weekly" {
		t.Errorf("unexpected schedule: %v", cfg.Schedule)
	}
	if cfg.UpdatedAt == nil || *cfg.UpdatedAt != "2026-12-01T10:00:00Z" {
		t.Errorf("unexpected updated_at: %v", cfg.UpdatedAt)
	}
}

func TestUnitCodeScanningDefaultSetup_Get_not_configured(t *testing.T) {
	t.Parallel()

	owner := newCodeScanningTestOwner(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"state": "not-configured"}`))
	})

	cfg, err := getCodeScanningDefaultSetupConfiguration(context.Background(), owner.v3client, "octo-org", "my-repo")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.State == nil || *cfg.State != "not-configured" {
		t.Errorf("unexpected state: %v", cfg.State)
	}
}

func TestUnitCodeScanningDefaultSetup_Update_request_construction(t *testing.T) {
	t.Parallel()

	var gotPath, gotMethod, gotContentType string
	var gotBody map[string]any
	owner := newCodeScanningTestOwner(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"state": "configured"}`))
	})

	runnerLabel := "linux-large"
	opts := &codeScanningDefaultSetupUpdateOptions{
		State:       "configured",
		QuerySuite:  github.String("default"),
		ThreatModel: github.String("remote"),
		RunnerType:  github.String("labeled"),
		RunnerLabel: &runnerLabel,
		Languages:   []string{"go", "python"},
	}

	result, err := updateCodeScanningDefaultSetupConfiguration(context.Background(), owner.v3client, "octo-org", "my-repo", opts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.RunID != nil {
		t.Errorf("unexpected run_id: %v", result.RunID)
	}

	if gotMethod != http.MethodPatch {
		t.Errorf("expected PATCH, got %s", gotMethod)
	}
	if gotPath != "/repos/octo-org/my-repo/code-scanning/default-setup" {
		t.Errorf("unexpected request path: %s", gotPath)
	}
	if !strings.Contains(gotContentType, "application/json") {
		t.Errorf("unexpected Content-Type: %s", gotContentType)
	}
	if gotBody["state"] != "configured" {
		t.Errorf("unexpected state in body: %v", gotBody["state"])
	}
	if gotBody["query_suite"] != "default" {
		t.Errorf("unexpected query_suite in body: %v", gotBody["query_suite"])
	}
	if gotBody["threat_model"] != "remote" {
		t.Errorf("unexpected threat_model in body: %v", gotBody["threat_model"])
	}
	if gotBody["runner_type"] != "labeled" {
		t.Errorf("unexpected runner_type in body: %v", gotBody["runner_type"])
	}
	if gotBody["runner_label"] != "linux-large" {
		t.Errorf("unexpected runner_label in body: %v", gotBody["runner_label"])
	}
	langs, ok := gotBody["languages"].([]any)
	if !ok || len(langs) != 2 || langs[0] != "go" || langs[1] != "python" {
		t.Errorf("unexpected languages in body: %v", gotBody["languages"])
	}
	if _, ok := gotBody["schedule"]; ok {
		t.Error("schedule must not be sent in the update request body")
	}
}

func TestUnitCodeScanningDefaultSetup_Update_async_202(t *testing.T) {
	t.Parallel()

	owner := newCodeScanningTestOwner(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"run_id": 42, "run_url": "https://api.github.com/repos/octo-org/my-repo/actions/runs/42"}`))
	})

	result, err := updateCodeScanningDefaultSetupConfiguration(context.Background(), owner.v3client, "octo-org", "my-repo", &codeScanningDefaultSetupUpdateOptions{
		State: "not-configured",
	})
	if err != nil {
		t.Fatalf("HTTP 202 must not be treated as an error, got: %v", err)
	}
	if result.RunID == nil || *result.RunID != 42 {
		t.Errorf("unexpected run_id: %v", result.RunID)
	}
}

func TestUnitCodeScanningDefaultSetup_api_error_messages(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name       string
		status     int
		body       string
		wantSubstr string
	}{
		{
			name:       "403 GHAS not enabled",
			status:     http.StatusForbidden,
			body:       `{"message": "Forbidden", "documentation_url": "https://docs.github.com/rest"}`,
			wantSubstr: "Advanced Security",
		},
		{
			name:       "404 repository not found",
			status:     http.StatusNotFound,
			body:       `{"message": "Not Found", "documentation_url": "https://docs.github.com/rest"}`,
			wantSubstr: "verify the repository exists",
		},
		{
			name:       "409 validation run in progress",
			status:     http.StatusConflict,
			body:       `{"message": "Conflict", "documentation_url": "https://docs.github.com/rest"}`,
			wantSubstr: "validation run",
		},
		{
			name:       "422 repository not in required state",
			status:     http.StatusUnprocessableEntity,
			body:       `{"message": "Validation Failed", "documentation_url": "https://docs.github.com/rest"}`,
			wantSubstr: "not in a state",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			owner := newCodeScanningTestOwner(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})

			_, err := updateCodeScanningDefaultSetupConfiguration(context.Background(), owner.v3client, "octo-org", "my-repo", &codeScanningDefaultSetupUpdateOptions{State: "configured"})
			if err == nil {
				t.Fatal("expected an error")
			}

			err = codeScanningDefaultSetupError(err, "update", "octo-org", "my-repo")

			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantSubstr)
			}
		})
	}
}

func TestUnitCodeScanningDefaultSetup_schema_validation(t *testing.T) {
	t.Parallel()

	r := resourceGithubCodeScanningDefaultSetup()

	stateDiag := r.Schema["state"].ValidateDiagFunc("not-configured", nil)
	if stateDiag.HasError() {
		t.Errorf("state 'not-configured' must be valid: %v", stateDiag)
	}

	stateDiag = r.Schema["state"].ValidateDiagFunc("disabled", nil)
	if !stateDiag.HasError() {
		t.Error("state 'disabled' must be rejected")
	}

	querySuiteDiag := r.Schema["query_suite"].ValidateDiagFunc("extended", nil)
	if querySuiteDiag.HasError() {
		t.Errorf("query_suite 'extended' must be valid: %v", querySuiteDiag)
	}

	threatModelDiag := r.Schema["threat_model"].ValidateDiagFunc("remote_and_local", nil)
	if threatModelDiag.HasError() {
		t.Errorf("threat_model 'remote_and_local' must be valid: %v", threatModelDiag)
	}

	runnerTypeDiag := r.Schema["runner_type"].ValidateDiagFunc("labeled", nil)
	if runnerTypeDiag.HasError() {
		t.Errorf("runner_type 'labeled' must be valid: %v", runnerTypeDiag)
	}

	languageDiag := r.Schema["languages"].Elem.(*schema.Schema).ValidateDiagFunc("rust", nil)
	if !languageDiag.HasError() {
		t.Error("language 'rust' is not supported by the API and must be rejected")
	}

	languageDiag = r.Schema["languages"].Elem.(*schema.Schema).ValidateDiagFunc("c-cpp", nil)
	if languageDiag.HasError() {
		t.Errorf("language 'c-cpp' must be valid: %v", languageDiag)
	}
}

func TestUnitCodeScanningDefaultSetup_options_from_data(t *testing.T) {
	t.Parallel()

	r := resourceGithubCodeScanningDefaultSetup()

	t.Run("minimal configuration only sends state", func(t *testing.T) {
		t.Parallel()

		d := schema.TestResourceDataRaw(t, r.Schema, map[string]any{
			"repository": "my-repo",
			"state":      "not-configured",
		})

		opts, err := codeScanningDefaultSetupOptionsFromData(d)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if opts.State != "not-configured" {
			t.Errorf("unexpected state: %s", opts.State)
		}
		if opts.QuerySuite != nil || opts.ThreatModel != nil || opts.RunnerType != nil || opts.RunnerLabel != nil || opts.Languages != nil {
			t.Errorf("expected all optional fields to be omitted, got %+v", opts)
		}
	})

	t.Run("full configuration", func(t *testing.T) {
		t.Parallel()

		d := schema.TestResourceDataRaw(t, r.Schema, map[string]any{
			"repository":   "my-repo",
			"state":        "configured",
			"query_suite":  "extended",
			"threat_model": "remote_and_local",
			"runner_type":  "labeled",
			"runner_label": "self-hosted-linux",
			"languages":    []any{"go", "python"},
		})

		opts, err := codeScanningDefaultSetupOptionsFromData(d)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if opts.State != "configured" {
			t.Errorf("unexpected state: %s", opts.State)
		}
		if opts.QuerySuite == nil || *opts.QuerySuite != "extended" {
			t.Errorf("unexpected query_suite: %v", opts.QuerySuite)
		}
		if opts.ThreatModel == nil || *opts.ThreatModel != "remote_and_local" {
			t.Errorf("unexpected threat_model: %v", opts.ThreatModel)
		}
		if opts.RunnerType == nil || *opts.RunnerType != "labeled" {
			t.Errorf("unexpected runner_type: %v", opts.RunnerType)
		}
		if opts.RunnerLabel == nil || *opts.RunnerLabel != "self-hosted-linux" {
			t.Errorf("unexpected runner_label: %v", opts.RunnerLabel)
		}
		if len(opts.Languages) != 2 {
			t.Errorf("unexpected languages: %v", opts.Languages)
		}
	})

	t.Run("runner_label without labeled runner_type is rejected", func(t *testing.T) {
		t.Parallel()

		d := schema.TestResourceDataRaw(t, r.Schema, map[string]any{
			"repository":   "my-repo",
			"state":        "configured",
			"runner_label": "self-hosted-linux",
		})

		_, err := codeScanningDefaultSetupOptionsFromData(d)
		if err == nil {
			t.Fatal("expected an error when runner_label is set without runner_type = 'labeled'")
		}
		if !strings.Contains(err.Error(), "runner_label") {
			t.Errorf("unexpected error: %v", err)
		}
	})
}

func TestUnitCodeScanningDefaultSetup_read_missing_repository_clears_id(t *testing.T) {
	t.Parallel()

	owner := newCodeScanningTestOwner(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message": "Not Found", "documentation_url": "https://docs.github.com/rest"}`))
	})

	r := resourceGithubCodeScanningDefaultSetup()
	d := schema.TestResourceDataRaw(t, r.Schema, map[string]any{
		"repository": "deleted-repo",
		"state":      "configured",
	})
	d.SetId("deleted-repo")

	if diags := resourceGithubCodeScanningDefaultSetupRead(context.Background(), d, owner); diags.HasError() {
		t.Fatalf("unexpected error: %v", diags)
	}
	if d.Id() != "" {
		t.Errorf("expected the resource to be removed from state, got id %q", d.Id())
	}
}

func TestUnitCodeScanningDefaultSetup_read_syncs_state(t *testing.T) {
	t.Parallel()

	owner := newCodeScanningTestOwner(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"state": "not-configured",
			"query_suite": "default",
			"threat_model": "remote",
			"schedule": "weekly"
		}`))
	})

	r := resourceGithubCodeScanningDefaultSetup()
	d := schema.TestResourceDataRaw(t, r.Schema, map[string]any{
		"repository": "my-repo",
		"state":      "configured",
	})
	d.SetId("my-repo")

	if diags := resourceGithubCodeScanningDefaultSetupRead(context.Background(), d, owner); diags.HasError() {
		t.Fatalf("unexpected error: %v", diags)
	}
	if d.Get("state").(string) != "not-configured" {
		t.Errorf("drift not detected: state = %q", d.Get("state").(string))
	}
	if d.Get("query_suite").(string) != "default" {
		t.Errorf("unexpected query_suite: %q", d.Get("query_suite").(string))
	}
	if d.Get("threat_model").(string) != "remote" {
		t.Errorf("unexpected threat_model: %q", d.Get("threat_model").(string))
	}
}

func TestUnitCodeScanningDefaultSetup_wait_for_convergence(t *testing.T) {
	t.Parallel()

	// First poll reports the old state, second reports the desired state.
	calls := 0
	owner := newCodeScanningTestOwner(t, func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		state := "configured"
		if calls > 1 {
			state = "not-configured"
		}
		_, _ = w.Write([]byte(`{"state": "` + state + `"}`))
	})

	err := waitForCodeScanningDefaultSetupState(context.Background(), owner.v3client, "octo-org", "my-repo", "not-configured", 15*time.Second)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if calls < 2 {
		t.Errorf("expected at least 2 polls, got %d", calls)
	}
}
