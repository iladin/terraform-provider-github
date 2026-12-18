# Disables CodeQL default setup so the repository can be moved to an advanced
# (workflow-based) code scanning setup, which is required to analyze pull
# requests opened from forks.
#
# Note: creating this resource with state = "not-configured" only disables the
# default setup. Configuring the advanced CodeQL workflow itself (for example
# .github/workflows/codeql.yml) and any required status checks are separate
# concerns managed elsewhere.

resource "github_repository" "application" {
  name       = "example-application"
  visibility = "private"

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

resource "github_code_scanning_default_setup" "application" {
  repository = github_repository.application.name
  state      = "not-configured"
}
