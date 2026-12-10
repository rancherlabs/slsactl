package appco

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/rancherlabs/slsactl/pkg/internal"
	"github.com/sigstore/cosign/v3/cmd/cosign/cli/options"
	"github.com/sigstore/cosign/v3/cmd/cosign/cli/verify"
)

var (
	appCoKeys = []string{
		"https://apps.rancher.io/ap-pubkey.pem",
		"https://apps.rancher.io/suse-rancher-addons-pubkey.pem",
		"https://apps.rancher.io/suse-storage-pubkey.pem",
	}

	appCoRegistries = map[string]struct{}{
		"dp.apps.rancher.io": {},
	}

	appCoPrefixes = map[string]struct{}{
		"rancher/appco-": {},
	}
)

type Verifier struct {
	internal.UpstreamVerifier

	HashAlgorithm crypto.Hash
}

func (v *Verifier) Matches(image string) bool {
	ref, err := name.ParseReference(image, name.WeakValidation)
	if err != nil {
		slog.Debug("failed to parse image", "image", image, "error", err)
		return false
	}

	c := ref.Context()
	registry := c.RegistryStr()
	if _, ok := appCoRegistries[registry]; ok {
		return true
	}

	repo := internal.NormalizeRepo(c.RepositoryStr())
	for prefix := range appCoPrefixes {
		if strings.HasPrefix(repo, prefix) {
			return true
		}
	}
	return false
}

func (v *Verifier) Verify(ctx context.Context, image string) error {
	if !v.Matches(image) {
		return fmt.Errorf("%w %q", internal.ErrInvalidImage, image)
	}

	var errs []error
	for _, key := range appCoKeys {
		slog.DebugContext(ctx, "AppCo verification", "key", key)
		vc := verify.VerifyCommand{
			KeyRef:        key,
			CertRef:       key,
			RekorURL:      options.DefaultRekorURL,
			CheckClaims:   true,
			HashAlgorithm: v.HashAlgorithm,
		}

		err := v.UpstreamVerifier.Verify(ctx, vc, image)
		if err == nil {
			return nil
		}
		errs = append(errs, fmt.Errorf("key %s: %w", key, err))
		if ctx.Err() != nil {
			break
		}
	}

	return errors.Join(errs...)
}
