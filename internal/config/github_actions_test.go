package config

import "testing"

func TestGitHubActionsOptIn(t *testing.T) {
	for value, want := range map[string]bool{"": false, "false": false, "unknown": false, "true": true, "1": true, "yes": true} {
		t.Setenv("GITHUB_ACTIONS_OIDC_ENABLED", value)
		if Load().Auth.GitHubActionsOIDCEnabled != want {
			t.Errorf("unexpected GitHub Actions setting for %q", value)
		}
	}
}
