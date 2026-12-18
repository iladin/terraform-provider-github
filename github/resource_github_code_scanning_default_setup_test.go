package github

import (
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// These acceptance tests require a test account whose repositories can enable
// GitHub Advanced Security / Code Security, because the code scanning default
// setup endpoints return HTTP 403 otherwise. They are skipped unless
// GH_TEST_ADVANCED_SECURITY=true, matching the convention used by
// resource_github_repository_test.go.
func TestAccGithubCodeScanningDefaultSetup(t *testing.T) {
	t.Parallel()

	if !testAccConf.testAdvancedSecurity {
		t.Skip("Advanced Security is not enabled for this account (set GH_TEST_ADVANCED_SECURITY=true to run)")
	}

	t.Run("enables_disables_and_imports_default_setup", func(t *testing.T) {
		t.Parallel()

		randomID := acctest.RandStringFromCharSet(5, acctest.CharSetAlphaNum)
		repoName := fmt.Sprintf("%srepo-codeql-%s", testResourcePrefix, randomID)

		repoConfig := func(extra string) string {
			return fmt.Sprintf(`
				resource "github_repository" "test" {
					name        = "%[1]s"
					description = "Terraform acceptance tests %[1]s"
					visibility  = "private"
					auto_init   = true

					security_and_analysis {
						advanced_security {
							status = "enabled"
						}
						code_security {
							status = "enabled"
						}
						secret_scanning {
							status = "enabled"
						}
					}
				}

				resource "github_code_scanning_default_setup" "test" {
					repository = github_repository.test.name
					%[2]s
				}
			`, repoName, extra)
		}

		resource.Test(t, resource.TestCase{
			PreCheck:          func() { skipUnlessMode(t, individual) },
			ProviderFactories: providerFactories,
			Steps: []resource.TestStep{
				{
					// Enable default setup.
					Config: repoConfig(`state = "configured"`),
					Check: resource.ComposeTestCheckFunc(
						resource.TestCheckResourceAttr("github_code_scanning_default_setup.test", "repository", repoName),
						resource.TestCheckResourceAttr("github_code_scanning_default_setup.test", "state", "configured"),
						resource.TestCheckResourceAttrSet("github_code_scanning_default_setup.test", "updated_at"),
					),
				},
				{
					// Transition to not-configured, the state required before an
					// advanced (workflow-based) code scanning setup can be used.
					Config: repoConfig(`state = "not-configured"`),
					Check: resource.ComposeTestCheckFunc(
						resource.TestCheckResourceAttr("github_code_scanning_default_setup.test", "state", "not-configured"),
					),
				},
				{
					// Re-enable to confirm the resource manages updates in both
					// directions.
					Config: repoConfig(`state = "configured"`),
					Check: resource.ComposeTestCheckFunc(
						resource.TestCheckResourceAttr("github_code_scanning_default_setup.test", "state", "configured"),
					),
				},
				{
					// Import by repository name.
					Config:                  repoConfig(`state = "configured"`),
					ImportState:             true,
					ImportStateVerify:       true,
					ImportStateVerifyIgnore: []string{"updated_at"},
					ImportStateIdFunc: func(_ *terraform.State) (string, error) {
						return repoName, nil
					},
				},
			},
		})
	})
}
