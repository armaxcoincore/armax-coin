package wallet

import (
	"strings"
	"testing"
)

// TestValidateNewKeystorePassphrase covers the shared policy for passphrases of new keystores.
func TestValidateNewKeystorePassphrase(t *testing.T) {
	tests := []struct {
		name    string
		pass    string
		wantErr string
	}{
		{"empty", "", "at least 12 characters"},
		{"eleven characters", "abcdefghijk", "at least 12 characters"},
		{"legacy default", GetLegacyDefaultPassphrase(), "legacy default"},
		{"twelve characters", "abcdefghijkl", ""},
		{"long", "DisposableTestPass#2026", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateNewKeystorePassphrase(tc.pass)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}
