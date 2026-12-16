package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/go-github/v92/github"
)

// createRepositoryWithHashAlgorithmRequest mirrors the request body that go-github's RepositoriesService.Create sends,
// plus hash_algorithm, which go-github does not support yet.
// TODO: Remove once go-github exposes hash_algorithm on repository creation.
type createRepositoryWithHashAlgorithmRequest struct {
	Name                      *string        `json:"name,omitempty"`
	Description               *string        `json:"description,omitempty"`
	Homepage                  *string        `json:"homepage,omitempty"`
	Private                   *bool          `json:"private,omitempty"`
	Visibility                *string        `json:"visibility,omitempty"`
	HasIssues                 *bool          `json:"has_issues,omitempty"`
	HasProjects               *bool          `json:"has_projects,omitempty"`
	HasWiki                   *bool          `json:"has_wiki,omitempty"`
	HasDiscussions            *bool          `json:"has_discussions,omitempty"`
	IsTemplate                *bool          `json:"is_template,omitempty"`
	TeamID                    *int64         `json:"team_id,omitempty"`
	AutoInit                  *bool          `json:"auto_init,omitempty"`
	GitignoreTemplate         *string        `json:"gitignore_template,omitempty"`
	LicenseTemplate           *string        `json:"license_template,omitempty"`
	AllowSquashMerge          *bool          `json:"allow_squash_merge,omitempty"`
	AllowMergeCommit          *bool          `json:"allow_merge_commit,omitempty"`
	AllowRebaseMerge          *bool          `json:"allow_rebase_merge,omitempty"`
	AllowUpdateBranch         *bool          `json:"allow_update_branch,omitempty"`
	AllowAutoMerge            *bool          `json:"allow_auto_merge,omitempty"`
	AllowForking              *bool          `json:"allow_forking,omitempty"`
	DeleteBranchOnMerge       *bool          `json:"delete_branch_on_merge,omitempty"`
	UseSquashPRTitleAsDefault *bool          `json:"use_squash_pr_title_as_default,omitempty"`
	SquashMergeCommitTitle    *string        `json:"squash_merge_commit_title,omitempty"`
	SquashMergeCommitMessage  *string        `json:"squash_merge_commit_message,omitempty"`
	MergeCommitTitle          *string        `json:"merge_commit_title,omitempty"`
	MergeCommitMessage        *string        `json:"merge_commit_message,omitempty"`
	CustomProperties          map[string]any `json:"custom_properties,omitempty"`
	HashAlgorithm             string         `json:"hash_algorithm"`
}

// createRepositoryWithHashAlgorithm creates a repository for org, or for the authenticated user if org is empty.
func createRepositoryWithHashAlgorithm(ctx context.Context, client *github.Client, org string, repo *github.Repository, hashAlgorithm string) (*github.Repository, error) {
	u := "user/repos"
	if org != "" {
		u = fmt.Sprintf("orgs/%s/repos", org)
	}

	body := &createRepositoryWithHashAlgorithmRequest{
		Name:                      repo.Name,
		Description:               repo.Description,
		Homepage:                  repo.Homepage,
		Private:                   repo.Private,
		Visibility:                repo.Visibility,
		HasIssues:                 repo.HasIssues,
		HasProjects:               repo.HasProjects,
		HasWiki:                   repo.HasWiki,
		HasDiscussions:            repo.HasDiscussions,
		IsTemplate:                repo.IsTemplate,
		TeamID:                    repo.TeamID,
		AutoInit:                  repo.AutoInit,
		GitignoreTemplate:         repo.GitignoreTemplate,
		LicenseTemplate:           repo.LicenseTemplate,
		AllowSquashMerge:          repo.AllowSquashMerge,
		AllowMergeCommit:          repo.AllowMergeCommit,
		AllowRebaseMerge:          repo.AllowRebaseMerge,
		AllowUpdateBranch:         repo.AllowUpdateBranch,
		AllowAutoMerge:            repo.AllowAutoMerge,
		AllowForking:              repo.AllowForking,
		DeleteBranchOnMerge:       repo.DeleteBranchOnMerge,
		UseSquashPRTitleAsDefault: repo.UseSquashPRTitleAsDefault,
		SquashMergeCommitTitle:    repo.SquashMergeCommitTitle,
		SquashMergeCommitMessage:  repo.SquashMergeCommitMessage,
		MergeCommitTitle:          repo.MergeCommitTitle,
		MergeCommitMessage:        repo.MergeCommitMessage,
		CustomProperties:          repo.CustomProperties,
		HashAlgorithm:             hashAlgorithm,
	}

	req, err := client.NewRequest(ctx, http.MethodPost, u, body)
	if err != nil {
		return nil, err
	}

	var created *github.Repository
	if _, err := client.Do(req, &created); err != nil {
		return nil, err
	}
	return created, nil
}

// getRepositoryHashAlgorithm returns "sha1" or "sha256". GitHub Enterprise Server versions without the endpoint only
// support SHA-1, so a 404 is reported as "sha1".
func getRepositoryHashAlgorithm(ctx context.Context, client *github.Client, owner, repoName string) (string, error) {
	// Don't send the repository's ETag to a different endpoint.
	ctx = context.WithValue(ctx, ctxEtag, nil)

	req, err := client.NewRequest(ctx, http.MethodGet, fmt.Sprintf("repos/%s/%s/hash-algorithm", owner, repoName), nil)
	if err != nil {
		return "", err
	}

	var result struct {
		HashAlgorithm string `json:"hash_algorithm"`
	}
	if _, err := client.Do(req, &result); err != nil {
		if ghErr, ok := errors.AsType[*github.ErrorResponse](err); ok && ghErr.Response.StatusCode == http.StatusNotFound {
			return "sha1", nil
		}
		return "", err
	}
	return result.HashAlgorithm, nil
}
