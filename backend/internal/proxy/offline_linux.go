package proxy

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
)

// CheckOfflineGeneration runs under the existing generation lock. Do not
// select a provider, import secrets or trust an unrelated compiled config.
func CheckOfflineGeneration(ctx context.Context, name string) error {
	if !profileGeneration.MatchString(name) {
		return ErrInvalidProfile
	}
	m := NewProfileManager(ProfileStatePath)
	raw, err := os.ReadFile(filepath.Join(m.root, name, "config.json"))
	if err != nil {
		return ErrInvalidProfile
	}
	if name != "initial" {
		p, err := m.readProfile(name)
		if err != nil || p.SubscriptionID != "" || len(p.Groups) != 0 {
			return ErrInvalidProfile
		}
		compiled, err := CompileProfile(ProfileChange{Profile: p})
		if err != nil || !bytes.Equal(compiled, raw) {
			return ErrInvalidProfile
		}
	}
	return m.validate(ctx, raw)
}
