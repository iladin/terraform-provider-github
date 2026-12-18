package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/google/go-github/v92/github"
	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/retry"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

// codeScanningDefaultSetupTimeout bounds how long Terraform waits for GitHub to
// converge on a requested code scanning default setup configuration. The PATCH
// endpoint may answer with HTTP 202 while a validation run is scheduled in the
// background, so the configuration is polled until the reported state matches.
const codeScanningDefaultSetupTimeout = 2 * time.Minute

// Values confirmed against the GitHub REST API documentation for
// PATCH /repos/{owner}/{repo}/code-scanning/default-setup.
var (
	codeScanningDefaultSetupStates       = []string{"configured", "not-configured"}
	codeScanningDefaultSetupQuerySuites  = []string{"default", "extended"}
	codeScanningDefaultSetupThreatModels = []string{"remote", "remote_and_local"}
	codeScanningDefaultSetupRunnerTypes  = []string{"standard", "labeled"}
	codeScanningDefaultSetupLanguages    = []string{
		"actions",
		"c-cpp",
		"csharp",
		"go",
		"java-kotlin",
		"javascript-typescript",
		"python",
		"ruby",
		"swift",
	}
)

// codeScanningDefaultSetupConfiguration is the GET response of
// /repos/{owner}/{repo}/code-scanning/default-setup.
//
// It mirrors go-github's github.DefaultSetupConfiguration but additionally
// captures threat_model and schedule, which go-github v92 does not model.
type codeScanningDefaultSetupConfiguration struct {
	State       *string  `json:"state,omitempty"`
	Languages   []string `json:"languages,omitempty"`
	QuerySuite  *string  `json:"query_suite,omitempty"`
	ThreatModel *string  `json:"threat_model,omitempty"`
	Schedule    *string  `json:"schedule,omitempty"`
	UpdatedAt   *string  `json:"updated_at,omitempty"`
}

// codeScanningDefaultSetupUpdateOptions is the request body of
// PATCH /repos/{owner}/{repo}/code-scanning/default-setup.
//
// go-github v92's github.UpdateDefaultSetupConfigurationOptions does not model
// threat_model, runner_type, or runner_label, so this narrowly scoped type is
// sent through the shared client with client.NewRequest/client.Do, the same
// pattern used by resource_github_actions_hosted_runner.go.
type codeScanningDefaultSetupUpdateOptions struct {
	State       string   `json:"state"`
	QuerySuite  *string  `json:"query_suite,omitempty"`
	ThreatModel *string  `json:"threat_model,omitempty"`
	RunnerType  *string  `json:"runner_type,omitempty"`
	RunnerLabel *string  `json:"runner_label,omitempty"`
	Languages   []string `json:"languages,omitempty"`
}

type codeScanningDefaultSetupUpdateResult struct {
	RunID  *int64  `json:"run_id,omitempty"`
	RunURL *string `json:"run_url,omitempty"`
}

func codeScanningDefaultSetupURL(owner, repo string) string {
	return fmt.Sprintf("repos/%s/%s/code-scanning/default-setup", owner, repo)
}

// getCodeScanningDefaultSetupConfiguration retrieves the current configuration.
func getCodeScanningDefaultSetupConfiguration(ctx context.Context, client *github.Client, owner, repo string) (*codeScanningDefaultSetupConfiguration, error) {
	req, err := client.NewRequest(ctx, "GET", codeScanningDefaultSetupURL(owner, repo), nil)
	if err != nil {
		return nil, err
	}

	var cfg codeScanningDefaultSetupConfiguration
	if _, err := client.Do(req, &cfg); err != nil {
		return nil, err
	}

	return &cfg, nil
}

// updateCodeScanningDefaultSetupConfiguration applies the requested
// configuration. GitHub may accept the change asynchronously (HTTP 202 with a
// validation run_id); the 202 is not treated as an error.
func updateCodeScanningDefaultSetupConfiguration(ctx context.Context, client *github.Client, owner, repo string, opts *codeScanningDefaultSetupUpdateOptions) (*codeScanningDefaultSetupUpdateResult, error) {
	req, err := client.NewRequest(ctx, "PATCH", codeScanningDefaultSetupURL(owner, repo), opts)
	if err != nil {
		return nil, err
	}

	var result codeScanningDefaultSetupUpdateResult
	_, err = client.Do(req, &result)
	if err != nil {
		// GitHub may answer with HTTP 202 while a validation run is scheduled
		// in the background; the body carries the run_id. go-github reports 202
		// as an AcceptedError without decoding the body, so decode it here.
		accepted, ok := errors.AsType[*github.AcceptedError](err)
		if !ok {
			return nil, err
		}
		if len(accepted.Raw) > 0 {
			if err := json.Unmarshal(accepted.Raw, &result); err != nil {
				return nil, err
			}
		}
	}

	return &result, nil
}

// codeScanningDefaultSetupError turns GitHub API errors for this endpoint into
// actionable Terraform diagnostics.
func codeScanningDefaultSetupError(err error, operation, owner, repo string) error {
	if ghErr, ok := errors.AsType[*github.ErrorResponse](err); ok && ghErr.Response != nil {
		switch ghErr.Response.StatusCode {
		case http.StatusForbidden:
			return fmt.Errorf("error %s code scanning default setup for repository %s/%s: %w; GitHub refused the request because GitHub Advanced Security / Code Security is not enabled for the repository, the repository is archived, or an organization or enterprise policy blocks the change", operation, owner, repo, err)
		case http.StatusNotFound:
			return fmt.Errorf("error %s code scanning default setup for repository %s/%s: %w; verify the repository exists and is accessible with the configured credentials", operation, owner, repo, err)
		case http.StatusConflict:
			return fmt.Errorf("error %s code scanning default setup for repository %s/%s: %w; a code scanning validation run with a different configuration is already in progress, wait for it to finish and re-apply", operation, owner, repo, err)
		case http.StatusUnprocessableEntity:
			return fmt.Errorf("error %s code scanning default setup for repository %s/%s: %w; the repository is not in a state that allows this configuration change (for example an advanced setup workflow may already be in use)", operation, owner, repo, err)
		}
	}

	return fmt.Errorf("error %s code scanning default setup for repository %s/%s: %w", operation, owner, repo, err)
}

// codeScanningDefaultSetupOptionsFromData builds the PATCH request body from
// the Terraform resource data.
func codeScanningDefaultSetupOptionsFromData(d *schema.ResourceData) (*codeScanningDefaultSetupUpdateOptions, error) {
	opts := &codeScanningDefaultSetupUpdateOptions{
		State: d.Get("state").(string),
	}

	if v, ok := d.GetOk("query_suite"); ok {
		querySuite := v.(string)
		opts.QuerySuite = &querySuite
	}

	if v, ok := d.GetOk("threat_model"); ok {
		threatModel := v.(string)
		opts.ThreatModel = &threatModel
	}

	if v, ok := d.GetOk("runner_type"); ok {
		runnerType := v.(string)
		opts.RunnerType = &runnerType
	}

	runnerLabel := d.Get("runner_label").(string)
	if runnerLabel != "" {
		if v, ok := d.GetOk("runner_type"); !ok || v.(string) != "labeled" {
			return nil, fmt.Errorf("runner_label can only be set when runner_type is \"labeled\"")
		}
		opts.RunnerLabel = &runnerLabel
	}

	if v, ok := d.GetOk("languages"); ok {
		languages := make([]string, 0)
		for _, l := range v.(*schema.Set).List() {
			languages = append(languages, l.(string))
		}
		opts.Languages = languages
	}

	return opts, nil
}

// waitForCodeScanningDefaultSetupState polls the GET endpoint until GitHub
// reports the desired state. Configuration changes may be applied
// asynchronously when GitHub answers with HTTP 202.
func waitForCodeScanningDefaultSetupState(ctx context.Context, client *github.Client, owner, repo, wantState string, timeout time.Duration) error {
	conf := &retry.StateChangeConf{
		Pending: []string{"pending"},
		Target:  []string{"converged"},
		Refresh: func() (any, string, error) {
			cfg, err := getCodeScanningDefaultSetupConfiguration(ctx, client, owner, repo)
			if err != nil {
				return nil, "", err
			}
			if cfg.State != nil && *cfg.State == wantState {
				return cfg, "converged", nil
			}
			return cfg, "pending", nil
		},
		Timeout:    timeout,
		Delay:      2 * time.Second,
		MinTimeout: 2 * time.Second,
	}

	_, err := conf.WaitForStateContext(ctx)

	return err
}

func resourceGithubCodeScanningDefaultSetup() *schema.Resource {
	return &schema.Resource{
		CreateContext: resourceGithubCodeScanningDefaultSetupCreate,
		ReadContext:   resourceGithubCodeScanningDefaultSetupRead,
		UpdateContext: resourceGithubCodeScanningDefaultSetupUpdate,
		// Delete intentionally does not modify the repository; see the Delete
		// function for the documented contract.
		DeleteContext: resourceGithubCodeScanningDefaultSetupDelete,
		Importer: &schema.ResourceImporter{
			StateContext: schema.ImportStatePassthroughContext,
		},

		Description: "Manages the code scanning default setup (CodeQL default setup) configuration of a GitHub repository.",

		Schema: map[string]*schema.Schema{
			"repository": {
				Type:             schema.TypeString,
				Required:         true,
				ForceNew:         true,
				Description:      "The name of the repository (without the owner). The repository must be accessible with the credentials configured for the provider.",
				ValidateDiagFunc: validation.ToDiagFunc(validation.StringLenBetween(1, 100)),
			},
			"state": {
				Type:             schema.TypeString,
				Required:         true,
				Description:      "The desired state of the code scanning default setup. `configured` enables CodeQL default setup; `not-configured` disables it, which is a prerequisite for managing code scanning with an advanced (workflow-based) setup.",
				ValidateDiagFunc: validation.ToDiagFunc(validation.StringInSlice(codeScanningDefaultSetupStates, false)),
			},
			"query_suite": {
				Type:             schema.TypeString,
				Optional:         true,
				Computed:         true,
				Description:      "The CodeQL query suite to use. Possible values are `default` and `extended`.",
				ValidateDiagFunc: validation.ToDiagFunc(validation.StringInSlice(codeScanningDefaultSetupQuerySuites, false)),
			},
			"threat_model": {
				Type:             schema.TypeString,
				Optional:         true,
				Computed:         true,
				Description:      "The threat model to use for code scanning analysis. `remote` analyzes network-exposed code paths only; `remote_and_local` additionally includes local sources such as filesystem access, command-line arguments, database reads, environment variables, and standard input.",
				ValidateDiagFunc: validation.ToDiagFunc(validation.StringInSlice(codeScanningDefaultSetupThreatModels, false)),
			},
			"runner_type": {
				Type:             schema.TypeString,
				Optional:         true,
				Computed:         true,
				Description:      "The runner type used for the default setup analysis. Possible values are `standard` and `labeled`.",
				ValidateDiagFunc: validation.ToDiagFunc(validation.StringInSlice(codeScanningDefaultSetupRunnerTypes, false)),
			},
			"runner_label": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "The runner label to use. Can only be set when `runner_type` is `labeled`.",
			},
			"languages": {
				Type:        schema.TypeSet,
				Optional:    true,
				Computed:    true,
				Description: "The CodeQL languages analyzed by the default setup. Supported values are `actions`, `c-cpp`, `csharp`, `go`, `java-kotlin`, `javascript-typescript`, `python`, `ruby`, and `swift`.",
				Elem: &schema.Schema{
					Type:             schema.TypeString,
					ValidateDiagFunc: validation.ToDiagFunc(validation.StringInSlice(codeScanningDefaultSetupLanguages, false)),
				},
			},
			"schedule": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The schedule on which GitHub runs the default setup analysis (read-only).",
			},
			"updated_at": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The time the default setup configuration was last updated (read-only).",
			},
		},
	}
}

func resourceGithubCodeScanningDefaultSetupCreate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*Owner).v3client
	owner := meta.(*Owner).name
	repoName := d.Get("repository").(string)
	ctx = context.WithValue(ctx, ctxId, repoName)

	opts, err := codeScanningDefaultSetupOptionsFromData(d)
	if err != nil {
		return diag.FromErr(err)
	}

	result, err := updateCodeScanningDefaultSetupConfiguration(ctx, client, owner, repoName, opts)
	if err != nil {
		return diag.FromErr(codeScanningDefaultSetupError(err, "create", owner, repoName))
	}
	if result.RunID != nil {
		tflog.Info(ctx, "code scanning default setup update accepted", map[string]any{"run_id": *result.RunID})
	}

	d.SetId(repoName)

	if err := waitForCodeScanningDefaultSetupState(ctx, client, owner, repoName, opts.State, codeScanningDefaultSetupTimeout); err != nil {
		return diag.FromErr(fmt.Errorf("error waiting for code scanning default setup of repository %s/%s to reach state %q: %w", owner, repoName, opts.State, err))
	}

	return resourceGithubCodeScanningDefaultSetupRead(ctx, d, meta)
}

func resourceGithubCodeScanningDefaultSetupRead(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*Owner).v3client
	owner := meta.(*Owner).name
	repoName := d.Id()
	ctx = context.WithValue(ctx, ctxId, repoName)

	cfg, err := getCodeScanningDefaultSetupConfiguration(ctx, client, owner, repoName)
	if err != nil {
		if ghErr, ok := errors.AsType[*github.ErrorResponse](err); ok && ghErr.Response != nil && ghErr.Response.StatusCode == http.StatusNotFound {
			// The repository no longer exists (or is no longer visible to the
			// configured credentials); drop it from state so Terraform can plan
			// to recreate it.
			tflog.Warn(ctx, "code scanning default setup configuration not found, removing from state", map[string]any{"repository": repoName})
			d.SetId("")

			return nil
		}

		return diag.FromErr(codeScanningDefaultSetupError(err, "read", owner, repoName))
	}

	if cfg.State != nil {
		if err := d.Set("state", *cfg.State); err != nil {
			return diag.FromErr(err)
		}
	}
	if cfg.Languages != nil {
		if err := d.Set("languages", cfg.Languages); err != nil {
			return diag.FromErr(err)
		}
	}
	if cfg.QuerySuite != nil {
		if err := d.Set("query_suite", *cfg.QuerySuite); err != nil {
			return diag.FromErr(err)
		}
	}
	if cfg.ThreatModel != nil {
		if err := d.Set("threat_model", *cfg.ThreatModel); err != nil {
			return diag.FromErr(err)
		}
	}
	if cfg.Schedule != nil {
		if err := d.Set("schedule", *cfg.Schedule); err != nil {
			return diag.FromErr(err)
		}
	}
	if cfg.UpdatedAt != nil {
		if err := d.Set("updated_at", *cfg.UpdatedAt); err != nil {
			return diag.FromErr(err)
		}
	}
	// runner_type and runner_label are not returned by the GET endpoint, so
	// their state values (which were sent on the last apply) are preserved.

	return nil
}

func resourceGithubCodeScanningDefaultSetupUpdate(ctx context.Context, d *schema.ResourceData, meta any) diag.Diagnostics {
	client := meta.(*Owner).v3client
	owner := meta.(*Owner).name
	repoName := d.Id()
	ctx = context.WithValue(ctx, ctxId, repoName)

	opts, err := codeScanningDefaultSetupOptionsFromData(d)
	if err != nil {
		return diag.FromErr(err)
	}

	result, err := updateCodeScanningDefaultSetupConfiguration(ctx, client, owner, repoName, opts)
	if err != nil {
		return diag.FromErr(codeScanningDefaultSetupError(err, "update", owner, repoName))
	}
	if result.RunID != nil {
		tflog.Info(ctx, "code scanning default setup update accepted", map[string]any{"run_id": *result.RunID})
	}

	if err := waitForCodeScanningDefaultSetupState(ctx, client, owner, repoName, opts.State, codeScanningDefaultSetupTimeout); err != nil {
		return diag.FromErr(fmt.Errorf("error waiting for code scanning default setup of repository %s/%s to reach state %q: %w", owner, repoName, opts.State, err))
	}

	return resourceGithubCodeScanningDefaultSetupRead(ctx, d, meta)
}

// resourceGithubCodeScanningDefaultSetupDelete intentionally leaves the GitHub
// configuration untouched. Destroying this resource only removes it from
// Terraform state; it does not disable code scanning default setup and does
// not change any other repository security setting. This mirrors the
// "remove from state" convention for configuration resources where the API
// offers no meaningful "unset" operation and silently disabling security
// controls would be surprising.
func resourceGithubCodeScanningDefaultSetupDelete(_ context.Context, _ *schema.ResourceData, _ any) diag.Diagnostics {
	return nil
}
