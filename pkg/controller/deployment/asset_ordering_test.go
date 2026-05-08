package deployment

import (
	"os"
	"strings"
	"testing"
)

// TestRoleBeforeRoleBinding verifies that in every static-resource asset slice,
// each Role file appears before the RoleBinding that references it. The
// Kubernetes RBAC admission controller rejects RoleBindings whose referenced
// Role does not yet exist, so ordering matters.
func TestRoleBeforeRoleBinding(t *testing.T) {
	tests := []struct {
		name   string
		assets []string
	}{
		{
			name:   "cert-manager controller assets",
			assets: certManagerControllerAssetFiles,
		},
		{
			name:   "cert-manager cainjector assets",
			assets: certManagerCAInjectorAssetFiles,
		},
		{
			name:   "cert-manager webhook assets",
			assets: certManagerWebhookAssetFiles,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Build a map of file basename → index for quick lookup.
			indexByFile := make(map[string]int, len(tt.assets))
			for i, f := range tt.assets {
				indexByFile[f] = i
			}

			for _, rbFile := range tt.assets {
				if !strings.HasSuffix(rbFile, "-rb.yaml") {
					continue
				}
				// Derive the Role counterpart by stripping the "-rb.yaml" suffix
				// and looking for a file that:
				//   (a) ends with "-role.yaml", and
				//   (b) shares the longest common prefix with the RoleBinding file.
				rbBase := rbFile[:len(rbFile)-len("-rb.yaml")]
				// Also handle names like "cert-manager-cert-manager-tokenrequest-rb.yaml"
				// whose role is "cert-manager-tokenrequest-role.yaml" — search all files.
				for _, roleFile := range tt.assets {
					if !strings.HasSuffix(roleFile, "-role.yaml") {
						continue
					}
					roleBase := roleFile[:len(roleFile)-len("-role.yaml")]
					// The role base must be a suffix of the rolebinding base
					// (e.g. "cert-manager-tokenrequest" is a suffix of
					// "cert-manager-deployment/controller/cert-manager-cert-manager-tokenrequest").
					if !strings.HasSuffix(rbBase, roleBase[strings.LastIndex(roleBase, "/")+1:]) &&
						!strings.HasSuffix(rbBase, roleBase) {
						continue
					}
					rbIdx := indexByFile[rbFile]
					roleIdx := indexByFile[roleFile]
					if roleIdx >= rbIdx {
						t.Errorf(
							"Role %q (index %d) must appear before RoleBinding %q (index %d) in %s",
							roleFile, roleIdx, rbFile, rbIdx, tt.name,
						)
					}
				}
			}
		})
	}
}

// TestOperatorClusterRoleHasServiceAccountsToken verifies that the operator's
// ClusterRole manifest grants the serviceaccounts/token sub-resource. Without
// this permission, Kubernetes RBAC escalation prevention blocks the operator
// from creating the cert-manager-tokenrequest Role.
func TestOperatorClusterRoleHasServiceAccountsToken(t *testing.T) {
	// Tests run from the package directory; walk up to repo root.
	data, err := os.ReadFile("../../../config/rbac/role.yaml")
	if err != nil {
		t.Fatalf("cannot read config/rbac/role.yaml: %v", err)
	}
	if !strings.Contains(string(data), "serviceaccounts/token") {
		t.Error("config/rbac/role.yaml must include 'serviceaccounts/token' sub-resource " +
			"so the operator can create Roles that grant this permission")
	}
}

// TestBundleCSVHasServiceAccountsToken verifies that the OLM bundle
// ClusterServiceVersion clusterPermissions section also grants
// serviceaccounts/token, keeping it in sync with config/rbac/role.yaml.
func TestBundleCSVHasServiceAccountsToken(t *testing.T) {
	data, err := os.ReadFile("../../../bundle/manifests/cert-manager-operator.clusterserviceversion.yaml")
	if err != nil {
		t.Fatalf("cannot read bundle CSV: %v", err)
	}
	if !strings.Contains(string(data), "serviceaccounts/token") {
		t.Error("bundle CSV clusterPermissions must include 'serviceaccounts/token' " +
			"to match config/rbac/role.yaml")
	}
}
