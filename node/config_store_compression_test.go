package node

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/armaxcoincore/armax-coin/core"
)

// TestNodeConfig_StoreCompressionExplicitFalse checks that an explicit "store_compression": false
// in the config file turns compression off, true turns it on, and an absent key keeps the current
// default.
func TestNodeConfig_StoreCompressionExplicitFalse(t *testing.T) {
	defer core.SetStoreCompression(core.StoreCompressionEnabled())
	dir := t.TempDir()

	for _, tc := range []struct {
		name    string
		json    string
		initial bool
		want    bool
	}{
		{"explicit false", `{"store_compression": false}`, true, false},
		{"explicit true", `{"store_compression": true}`, false, true},
		{"absent keeps default on", `{}`, true, true},
		{"absent keeps env off", `{}`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, "armax.conf")
			if err := os.WriteFile(path, []byte(tc.json), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadConfig(path)
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			core.SetStoreCompression(tc.initial)
			cfg.ApplyStoreCompression()
			if got := core.StoreCompressionEnabled(); got != tc.want {
				t.Fatalf("compression after config %s = %v, want %v", tc.json, got, tc.want)
			}
		})
	}
}
