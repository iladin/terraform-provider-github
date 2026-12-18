# Enable CodeQL default setup with a custom query suite, threat model, and
# language selection.
resource "github_code_scanning_default_setup" "configured" {
  repository   = "my-repository"
  state        = "configured"
  query_suite  = "extended"
  threat_model = "remote_and_local"
  languages    = ["go", "python", "javascript-typescript"]
}

# Enable default setup on self-hosted runners with a specific label.
resource "github_code_scanning_default_setup" "labeled_runner" {
  repository   = "my-repository"
  state        = "configured"
  runner_type  = "labeled"
  runner_label = "self-hosted-linux"
}
