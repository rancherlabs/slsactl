package internal

import (
	"context"
	"errors"
	"strings"

	cosign "github.com/sigstore/cosign/v3/cmd/cosign/cli/verify"
)

var ErrInvalidImage = errors.New("invalid image")

type Verifier interface {
	Matches(image string) bool
	Verify(ctx context.Context, image string) error
}

type UpstreamVerifier interface {
	Verify(ctx context.Context, vc cosign.VerifyCommand, image string) error
}

// NormalizeRepo maps repositories under the authenticated namespace
// (rancher/authenticated/rancher/<name>) to their public equivalent (rancher/<name>).
func NormalizeRepo(repo string) string {
	return strings.Replace(repo, "rancher/authenticated/rancher/", "rancher/", 1)
}
