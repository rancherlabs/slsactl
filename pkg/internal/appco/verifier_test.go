package appco_test

import (
	"context"
	"crypto"
	"errors"
	"testing"

	"github.com/rancherlabs/slsactl/pkg/internal"
	"github.com/rancherlabs/slsactl/pkg/internal/appco"

	"github.com/sigstore/cosign/v3/cmd/cosign/cli/options"
	"github.com/sigstore/cosign/v3/cmd/cosign/cli/verify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestMatches(t *testing.T) {
	t.Parallel()

	registries := []string{"", "docker.io/"}
	tests := []struct {
		image       string
		want        bool
		wantKey     string
		hasRegistry bool
	}{
		{image: "rancher/appco-something", want: true},
		{image: "rancher/authenticated/rancher/appco-something", want: true},
		{image: "rancher/authenticated/rancher/rancher"},
		{image: "dp.apps.rancher.io/bar/fuzz", want: true, hasRegistry: true},
		{image: "rancher/elemental-operator"},
		{image: "suse/sles/15.7/foo"},
		{image: "bci/foo-bar"},
		{image: "rancher/mirrored-bci-busybox"},
		{image: "rancher/rancher"},
		{image: "fuzz/bar"},
	}

	for _, registry := range registries {
		for _, tc := range tests {
			image := tc.image
			if !tc.hasRegistry {
				image = registry + tc.image
			} else if registry != "" {
				continue
			}

			t.Run(image, func(t *testing.T) {
				t.Parallel()

				v := appco.Verifier{}
				got := v.Matches(image)
				assert.Equal(t, tc.want, got)
			})
		}
	}
}

func TestVerify(t *testing.T) {
	t.Parallel()

	const (
		apKey      = "https://apps.rancher.io/ap-pubkey.pem"
		storageKey = "https://apps.rancher.io/suse-storage-pubkey.pem"
	)
	vcFor := func(key string) verify.VerifyCommand {
		return verify.VerifyCommand{
			KeyRef:        key,
			CertRef:       key,
			RekorURL:      options.DefaultRekorURL,
			CheckClaims:   true,
			HashAlgorithm: crypto.SHA256,
		}
	}

	tests := []struct {
		name    string
		context context.Context //nolint
		image   string
		setup   func(*upstreamMock)
		wantErr error
	}{
		{
			name:    "Invalid image",
			context: context.TODO(),
			image:   "foo/bar",
			wantErr: internal.ErrInvalidImage,
		},
		{
			name:    "Success",
			context: context.TODO(),
			image:   "rancher/appco-foo",
			setup: func(m *upstreamMock) {
				m.On("Verify", context.TODO(), vcFor(apKey), "rancher/appco-foo").Return(nil)
			},
		},
		{
			name:    "Return upstream error",
			context: context.TODO(),
			image:   "rancher/appco-foo",
			setup: func(m *upstreamMock) {
				m.On("Verify", context.TODO(), vcFor(apKey), "rancher/appco-foo").Return(
					errors.New(`first failure`))
				m.On("Verify", context.TODO(), vcFor("https://apps.rancher.io/suse-rancher-addons-pubkey.pem"), "rancher/appco-foo").Return(
					errors.New(`addons failure`))
				m.On("Verify", context.TODO(), vcFor(storageKey), "rancher/appco-foo").Return(
					errors.New(`second failure`))
			},
			wantErr: errors.New("key " + apKey + ": first failure\nkey https://apps.rancher.io/suse-rancher-addons-pubkey.pem: addons failure\nkey " + storageKey + ": second failure"),
		},
		{
			name:    "First key success skips second key",
			context: context.TODO(),
			image:   "rancher/appco-foo",
			setup: func(m *upstreamMock) {
				m.On("Verify", context.TODO(), vcFor(apKey), "rancher/appco-foo").Return(nil).Once()
			},
		},
		{
			name:    "Fallback to third key",
			context: context.TODO(),
			image:   "dp.apps.rancher.io/containers/longhorn-backing-image-manager:1.12.2-6.1",
			setup: func(m *upstreamMock) {
				image := "dp.apps.rancher.io/containers/longhorn-backing-image-manager:1.12.2-6.1"
				m.On("Verify", context.TODO(), vcFor(apKey), image).Return(
					errors.New(`no matching signatures`))
				m.On("Verify", context.TODO(), vcFor("https://apps.rancher.io/suse-rancher-addons-pubkey.pem"), image).Return(
					errors.New(`no matching signatures`))
				m.On("Verify", context.TODO(), vcFor(storageKey), image).Return(nil)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := new(upstreamMock)
			sut := &appco.Verifier{
				HashAlgorithm:    crypto.SHA256,
				UpstreamVerifier: m,
			}

			if tc.setup != nil {
				tc.setup(m)
			}

			err := sut.Verify(tc.context, tc.image)
			if tc.wantErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.wantErr.Error())
			}

			m.AssertExpectations(t)
		})
	}
}

type upstreamMock struct {
	mock.Mock
}

func (m *upstreamMock) Verify(ctx context.Context, vc verify.VerifyCommand, image string) error {
	args := m.Called(ctx, vc, image)

	return args.Error(0)
}
