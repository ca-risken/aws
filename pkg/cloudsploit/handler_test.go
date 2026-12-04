package cloudsploit

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ca-risken/common/pkg/logging"
)

func TestNewSqsHandlerRetiredPlugins(t *testing.T) {
	cases := []struct {
		name     string
		external bool
	}{
		{name: "embedded setting"},
		{name: "external setting", external: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := ""
			if tc.external {
				path = filepath.Join(t.TempDir(), "cloudsploit.yaml")
				if err := os.WriteFile(path, []byte("defaultScore: 3\nignorePlugin:\n  - EC2/ebsSnapshotPublic\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			handler, err := NewSqsHandler(nil, nil, nil, nil, path, logging.NewLogger())
			if err != nil {
				t.Fatal(err)
			}
			for _, plugin := range []string{
				"Elastic Transcoder/pipelineDataEncrypted",
				"Elastic Transcoder/jobOutputsEncrypted",
				"EC2/ebsSnapshotPublic",
			} {
				if !handler.cloudsploitSetting.IsIgnorePlugin(plugin) {
					t.Errorf("plugin %s must be excluded", plugin)
				}
			}
			if handler.cloudsploitSetting.IsIgnorePlugin("KMS/kmsDefaultKeyUsage") {
				t.Error("KMS default key checks must remain enabled")
			}
		})
	}
}
