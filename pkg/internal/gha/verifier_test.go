package gha

import (
	"context"
	"crypto"
	"errors"
	"testing"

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
		{image: "foo/bar", want: true},
		{image: "bar/foo", want: true},
		{image: "rancher/foo", want: true},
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

				v := Verifier{}
				got := v.Matches(image)
				assert.Equal(t, tc.want, got)
			})
		}
	}
}

type certificateIdentityTest struct {
	image   string
	want    string
	wantErr string
}

func TestCertificateIdentity(t *testing.T) {
	t.Parallel()

	tests := []certificateIdentityTest{
		{
			image: "registry.rancher.com/rancher/foobar:v1.0.0",
			want:  "^https://github.com/rancher/foobar/.github/workflows/release.(yml|yaml)@refs/tags/v1.0.0$",
		},
		{
			image: "registry.rancher.com/rancher/authenticated/rancher/foobar:v1.0.0",
			want:  "^https://github.com/rancher/foobar/.github/workflows/release.(yml|yaml)@refs/tags/v1.0.0$",
		},
		{
			image: "registry.rancher.com/rancher/authenticated/rancher/fleet-agent:v0.13.0",
			want:  "^https://github.com/rancher/fleet/.github/workflows/release.(yml|yaml)@refs/tags/v0.13.0$",
		},
		{
			image: "registry.rancher.com/rancher/authenticated/rancher/rancher-server:v2.12.0",
			want:  "^https://github.com/rancher/rancher-prime/.github/workflows/(release|alpha-release|rc-release).yml@refs/tags/v",
		},
		{
			image: "registry.rancher.com/rancher/authenticated/rancher/cluster-api-controller:v1.0.0",
			want:  "^https://github.com/rancher/clusterapi-forks/.github/workflows/core.yaml@refs/heads/main$",
		},
		{
			image: "registry.rancher.com/rancher/authenticated/rancher/mirrored-cilium-cilium:v1.17.0",
			want:  "^https://github.com/cilium/cilium/.github/workflows/build-images-releases.yaml@refs/tags/v",
		},
		{
			image: "rancher/rke2:v0.0.7",
			want:  "^https://github.com/rancher/rke2/.github/workflows/release.(yml|yaml)@refs/tags/v0.0.7$",
		},
		{
			image: "rancher/rke2:v0.0.7-rke2foo2",
			want:  "^https://github.com/rancher/rke2/.github/workflows/release.(yml|yaml)@refs/tags/v0.0.7(\\+|&#43;)rke2foo2$",
		},
		{
			image: "rancher/hardened-kubernetes:v1.32.3-rke2r1-build20250312",
			want:  "^https://github.com/rancher/image-build-kubernetes/.github/workflows/release.(yml|yaml)@refs/tags/v1.32.3-rke2r1-build20250312$",
		},
		{
			image: "rancher/hardened-multus-cni:v1.32.3-arch",
			want:  "^https://github.com/rancher/image-build-multus/.github/workflows/release.(yml|yaml)@refs/tags/v1.32.3$",
		},
		{
			image: "rancher/hardened-etcd:v3.5.16-k3s1-build20241106",
			want:  "^https://github.com/rancher/image-build-etcd/.github/workflows/(image-push|release).yml@refs/tags/v",
		},
		{
			image: "rancher/hardened-multus-dynamic-networks-controller:v0.3.7-build20250711",
			want:  "^https://github.com/rancher/image-build-multus-dynamic-networks-controller/.github/workflows/release.(yml|yaml)@refs/tags/v0.3.7-build20250711$",
		},
		{
			image: "rancher/hardened-foo:v1.2.3",
			want:  "^https://github.com/rancher/image-build-foo/.github/workflows/release.(yml|yaml)@refs/tags/v1.2.3$",
		},
		{
			image:   "",
			wantErr: "invalid image name",
		},
		{
			image:   "foo/bar",
			wantErr: "missing image tag",
		},
		{
			image:   "foo/bar:",
			wantErr: "missing image tag",
		},
		{
			image:   "foo/bar@sha256:a32d91ba265e6fcb1963c28bb688d0b799a1966f30f6ea17d8eca1d436bbc267",
			wantErr: "missing image tag",
		},
		{
			image: "bar/foo:v3.14@sha256:a32d91ba265e6fcb1963c28bb688d0b799a1966f30f6ea17d8eca1d436bbc267",
			want:  "^https://github.com/bar/foo/.github/workflows/release.(yml|yaml)@refs/tags/v3.14$",
		},
		{
			image:   "foo:bar",
			wantErr: "unsupported image name",
		},
		{
			image: "localhost:5000/foo/bar:v0.0.7",
			want:  "^https://github.com/foo/bar/.github/workflows/release.(yml|yaml)@refs/tags/v0.0.7$",
		},
		{
			image: "rocker.local/foo/bar:v0.0.7",
			want:  "^https://github.com/foo/bar/.github/workflows/release.(yml|yaml)@refs/tags/v0.0.7$",
		},
		{
			image: "rocker.local/bar/foo/bar:v3.14",
			want:  "^https://github.com/foo/bar/.github/workflows/release.(yml|yaml)@refs/tags/v3.14$",
		},
		{
			image: "rancher/rke2-runtime:v0.0.7",
			want:  "^https://github.com/rancher/rke2/.github/workflows/release.(yml|yaml)@refs/tags/v0.0.7$",
		},
		{
			image: "rocker.local/foo/bar:v0.0.7-amd64", // single tag may yield arch-specific images
			want:  "^https://github.com/foo/bar/.github/workflows/release.(yml|yaml)@refs/tags/v0.0.7$",
		},
		{
			image: "rocker.local/foo/bar:v0.0.7-arm64", // single tag may yield arch-specific images
			want:  "^https://github.com/foo/bar/.github/workflows/release.(yml|yaml)@refs/tags/v0.0.7$",
		},
		{
			image: "rocker.local/foo/bar:v0.0.7-s390x", // single tag may yield arch-specific images
			want:  "^https://github.com/foo/bar/.github/workflows/release.(yml|yaml)@refs/tags/v0.0.7$",
		},
		{
			image: "rocker.local/foo/bar:v0.0.7-windows-amd64", // single tag may yield arch-specific images
			want:  "^https://github.com/foo/bar/.github/workflows/release.(yml|yaml)@refs/tags/v0.0.7$",
		},
		{
			image: "rocker.local/foo/bar:v0.0.7-windows-arm64", // single tag may yield arch-specific images
			want:  "^https://github.com/foo/bar/.github/workflows/release.(yml|yaml)@refs/tags/v0.0.7$",
		},
		{
			image: "rocker.local/foo/bar:v0.0.7-linux-amd64", // single tag may yield arch-specific images
			want:  "^https://github.com/foo/bar/.github/workflows/release.(yml|yaml)@refs/tags/v0.0.7$",
		},
		{
			image: "rocker.local/foo/bar:v0.0.7-linux-arm64", // single tag may yield arch-specific images
			want:  "^https://github.com/foo/bar/.github/workflows/release.(yml|yaml)@refs/tags/v0.0.7$",
		},
		{
			image: "rocker.local/foo/bar:v0.0.7-build12345",
			want:  "^https://github.com/foo/bar/.github/workflows/release.(yml|yaml)@refs/tags/v0.0.7-build12345$",
		},
		{
			image: "rancher/neuvector-controller:5.4.2",
			want:  "^https://github.com/neuvector/neuvector/.github/workflows/release.(yml|yaml)@refs/tags/v5.4.2$",
		},
		{
			image: "rancher/neuvector-scanner:3.685",
			want:  "^https://github.com/neuvector/scanner/.github/workflows/release.(yml|yaml)@refs/tags/v3.685$",
		},
		{
			image: "rancher/mirrored-cilium-cilium:v1.17.0",
			want:  "^https://github.com/cilium/cilium/.github/workflows/build-images-releases.yaml@refs/tags/v",
		},
		{
			image: "rancher/system-agent-installer-k3s:v1.34.2-k3s1-linux-arm64",
			want:  "^https://github.com/rancher/system-agent-installer-k3s/.github/workflows/release.(yml|yaml)@refs/tags/v1.34.2\\+k3s1$",
		},
		{
			image: "rancher/system-agent:v0.3.16-rc.2-linux-amd64-suc",
			want:  "^https://github.com/rancher/system-agent/.github/workflows/release.(yml|yaml)@refs/tags/v0.3.16-rc.2$",
		},
		{
			image: "rancher/system-agent:v0.3.16-rc.2-linux-arm64-suc",
			want:  "^https://github.com/rancher/system-agent/.github/workflows/release.(yml|yaml)@refs/tags/v0.3.16-rc.2$",
		},
		{
			image: "rancher/system-agent:v0.3.16-rc.2-suc",
			want:  "^https://github.com/rancher/system-agent/.github/workflows/release.(yml|yaml)@refs/tags/v0.3.16-rc.2$",
		},
		{
			image: "rancher/system-agent-installer-rke2:v1.34.2-rke2r1-windows-ltsc2022-amd64",
			want:  "^https://github.com/rancher/system-agent-installer-rke2/.github/workflows/release.(yml|yaml)@refs/tags/v1.34.2\\+rke2r1$",
		},
		{
			image: "rancher/system-agent-installer-rke2:v1.34.2-rke2r1-windows-1809-amd64",
			want:  "^https://github.com/rancher/system-agent-installer-rke2/.github/workflows/release.(yml|yaml)@refs/tags/v1.34.2\\+rke2r1$",
		},
		{
			image: "rancher/system-agent-installer-rke2:v1.34.2-rke2r1-windows-1809-arm64",
			want:  "^https://github.com/rancher/system-agent-installer-rke2/.github/workflows/release.(yml|yaml)@refs/tags/v1.34.2\\+rke2r1$",
		},
		{
			image: "ghcr.io/kubewarden/adm-controller/policy-server:v1.36.0-alpha",
			want:  "^https://github.com/kubewarden/(adm-controller/.github/workflows/release.ya?ml@refs/tags/v|github-actions/.github/workflows/container-release.yml@)",
		},
		{
			image: "ghcr.io/kubewarden/adm-controller/audit-scanner:v1.36.0-alpha",
			want:  "^https://github.com/kubewarden/(adm-controller/.github/workflows/release.ya?ml@refs/tags/v|github-actions/.github/workflows/container-release.yml@)",
		},
		{
			image: "ghcr.io/kubewarden/adm-controller/controller:v1.36.0-alpha",
			want:  "^https://github.com/kubewarden/(adm-controller/.github/workflows/release.ya?ml@refs/tags/v|github-actions/.github/workflows/container-release.yml@)",
		},
		{
			image: "ghcr.io/kubewarden/policy-server:v1.19.0",
			want:  "^https://github.com/kubewarden/(policy-server|kubewarden-controller)/.github/workflows/release.ya?ml@refs/tags/v",
		},
		{
			image: "ghcr.io/kubewarden/audit-scanner:v1.19.0",
			want:  "^https://github.com/kubewarden/(audit-scanner|kubewarden-controller)/.github/workflows/release.ya?ml@refs/tags/v",
		},
		{
			image: "rancher/cluster-api-provider-rke2-bootstrap:v0.24.3",
			want:  "^https://github.com/rancher/cluster-api-provider-rke2/.github/workflows/release.(yml|yaml)@refs/tags/v0.24.3$",
		},
		{
			image: "rancher/cluster-api-provider-rke2-controlplane:v0.24.3",
			want:  "^https://github.com/rancher/cluster-api-provider-rke2/.github/workflows/release.(yml|yaml)@refs/tags/v0.24.3$",
		},
		{
			image: "rancher/mirrored-foo-bar:v1.2.3",
			want:  "^https://github.com/rancher/artifact-mirror/.github/workflows/sign-images.yml@refs/heads/master$",
		},
		{
			image: "rancher/mirrored-cilium-envoy:v1.2.3",
			want:  "^https://github.com/cilium/proxy/.github/workflows/build-envoy-images-release.yaml@refs/heads/v",
		},
		{
			image: "rancher/local-path-provisioner:v0.0.39",
			want:  "^https://github.com/rancher/local-path-provisioner/.github/workflows/build.yml@refs/tags/v.*$",
		},
	}

	testCertificateIdentities(t, tests)
}

func TestHarvesterCertificateIdentities(t *testing.T) {
	t.Parallel()

	const (
		csiLVMIdentity             = "^https://github.com/harvester/csi-driver-lvm/.github/workflows/factory.yml@refs/(heads/(main|v.*)|tags/prime-.*)$"
		eventrouterIdentity        = "^https://github.com/harvester/eventrouter/.github/workflows/factory.yml@refs/(heads/(master|v.*)|tags/prime-.*)$"
		forkliftIdentity           = "^https://github.com/harvester/forklift-packaging/.github/workflows/template-build.yml@refs/(heads/(main|release/v.*|v.*)|tags/v.*)$"
		harvesterIdentity          = "^https://github.com/harvester/harvester/.github/workflows/build-prime.yml@refs/(heads/(release-prime-|prime-)?v.*|tags/(prime-)?v.*)$"
		kubeovnIdentity            = "^https://github.com/harvester/kubeovn-operator/.github/workflows/template-build.yml@refs/(heads/(main|v.*|release-.*)|tags/prime-.*)$"
		loadBalancerIdentity       = "^https://github.com/harvester/load-balancer-harvester/.github/workflows/template-build.yml@refs/(heads/(master|v.*)|tags/prime-.*)$"
		mcpServerIdentity          = "^https://github.com/harvester/harvester-mcp-server/.github/workflows/release.yml@refs/(heads/(main|v.*)|tags/v.*)$"
		networkControllerIdentity  = "^https://github.com/harvester/network-controller-harvester/.github/workflows/template-build.yml@refs/(heads/(master|v.*)|tags/prime-.*)$"
		networkFSIdentity          = "^https://github.com/harvester/networkfs-manager/.github/workflows/factory.yml@refs/(heads/(main|v.*)|tags/prime-.*)$"
		nodeDiskManagerIdentity    = "^https://github.com/harvester/node-disk-manager/.github/workflows/factory.yaml@refs/(heads/(master|v.*)|tags/prime-.*)$"
		nodeManagerIdentity        = "^https://github.com/harvester/node-manager/.github/workflows/template-build.yml@refs/(heads/(master|v.*)|tags/prime-.*)$"
		osIdentity                 = "^https://github.com/harvester/os2/.github/workflows/factory.yml@refs/(heads/(sle-micro|harvester-v.*)|tags/(prime-)?v.*)$"
		pciDevicesIdentity         = "^https://github.com/harvester/pcidevices/.github/workflows/template-build.yml@refs/(heads/(master|v.*)|tags/prime-.*)$"
		seederIdentity             = "^https://github.com/harvester/seeder/.github/workflows/template-build.yml@refs/(heads/(main|v.*)|tags/prime-.*)$"
		supportBundleKitIdentity   = "^https://github.com/rancher/support-bundle-kit/.github/workflows/template-build.yml@refs/(heads/master|tags/v.*)$"
		vmImportControllerIdentity = "^https://github.com/harvester/vm-import-controller/.github/workflows/template-build.yml@refs/(heads/(main|v.*)|tags/prime-.*)$"
	)

	tests := []certificateIdentityTest{
		{image: "harvester/harvester-node-manager:prime-v1.0.0", want: nodeManagerIdentity},
		{image: "harvester/harvester-node-manager-webhook:prime-v1.0.0", want: nodeManagerIdentity},
		{image: "harvester/harvester-mcp-server:v1.0.0", want: mcpServerIdentity},
		{image: "harvester/harvester-lvm-csi-plugin:prime-v1.0.0", want: csiLVMIdentity},
		{image: "harvester/harvester-lvm-provisioner:prime-v1.0.0", want: csiLVMIdentity},
		{image: "harvester/harvester-lvm-csi-driver-webhook:prime-v1.0.0", want: csiLVMIdentity},
		{image: "harvester/support-bundle-kit:v1.0.0", want: supportBundleKitIdentity},
		{image: "harvester/harvester-kubeovn-operator:prime-v1.0.0", want: kubeovnIdentity},
		{image: "harvester/harvester-eventrouter:prime-v1.0.0", want: eventrouterIdentity},
		{image: "harvester/harvester-ansible-operator:v1.0.0", want: forkliftIdentity},
		{image: "harvester/harvester-forklift-api:v1.0.0", want: forkliftIdentity},
		{image: "harvester/harvester-forklift-controller:v1.0.0", want: forkliftIdentity},
		{image: "harvester/harvester-forklift-operator:v1.0.0", want: forkliftIdentity},
		{image: "harvester/harvester-openstack-populator:v1.0.0", want: forkliftIdentity},
		{image: "harvester/harvester-ova-provider-server:v1.0.0", want: forkliftIdentity},
		{image: "harvester/harvester-ovirt-populator:v1.0.0", want: forkliftIdentity},
		{image: "harvester/harvester-populator-controller:v1.0.0", want: forkliftIdentity},
		{image: "harvester/harvester-validation:v1.0.0", want: forkliftIdentity},
		{image: "harvester/harvester-virt-v2v:v1.0.0", want: forkliftIdentity},
		{image: "harvester/harvester-vsphere-xcopy-populator:v1.0.0", want: forkliftIdentity},
		{image: "harvester/harvester-network-controller:prime-v1.0.0", want: networkControllerIdentity},
		{image: "harvester/harvester-network-helper:prime-v1.0.0", want: networkControllerIdentity},
		{image: "harvester/harvester-network-webhook:prime-v1.0.0", want: networkControllerIdentity},
		{image: "harvester/harvester-load-balancer:prime-v1.0.0", want: loadBalancerIdentity},
		{image: "harvester/harvester-load-balancer-webhook:prime-v1.0.0", want: loadBalancerIdentity},
		{image: "harvester/harvester-networkfs-manager:prime-v1.0.0", want: networkFSIdentity},
		{image: "harvester/harvester-node-disk-manager:prime-v1.0.0", want: nodeDiskManagerIdentity},
		{image: "harvester/harvester-node-disk-manager-webhook:prime-v1.0.0", want: nodeDiskManagerIdentity},
		{image: "harvester/harvester-seeder:prime-v1.0.0", want: seederIdentity},
		{image: "harvester/harvester-os:prime-v1.0.0", want: osIdentity},
		{image: "harvester/harvester-nvidia-driver-toolkit:prime-v1.0.0", want: osIdentity},
		{image: "harvester/harvester-kernel-module-devel:prime-v1.0.0", want: osIdentity},
		{image: "harvester/harvester-os:v1.9-20261019", want: osIdentity},
		{image: "harvester/harvester-nvidia-driver-toolkit:v1.10.0-dev-20261011", want: osIdentity},
		{image: "harvester/harvester-pcidevices:prime-v1.0.0", want: pciDevicesIdentity},
		{image: "harvester/harvester-vm-import-controller:prime-v1.0.0", want: vmImportControllerIdentity},
		{image: "harvester/harvester:v1.8.0", want: harvesterIdentity},
		{image: "harvester/harvester-webhook:v1.8.0", want: harvesterIdentity},
		{image: "harvester/harvester-upgrade:v1.8.0", want: harvesterIdentity},
		{image: "harvester/harvester-cluster-repo:v1.8.0", want: harvesterIdentity},
	}

	testCertificateIdentities(t, tests)
}

func TestSUSEObservabilityCertificateIdentities(t *testing.T) {
	t.Parallel()

	const (
		dockerImagesIdentity     = "^https://github.com/StackVista/docker-images/.github/workflows/build-single-image.yml@refs/heads/main$"
		stackGraphIdentity       = "^https://github.com/StackVista/StackGraph/.github/workflows/ci.yml@refs/heads/master$"
		stackStateIdentity       = "^https://github.com/StackVista/stackstate/.github/workflows/_reusable-docker-build.yml@refs/heads/master$"
		agentIdentity            = "^https://github.com/StackVista/stackstate-agent/.github/workflows/build-deb.yml@refs/heads/stackstate-[0-9.]+$"
		clusterAgentIdentity     = "^https://github.com/StackVista/stackstate-agent/.github/workflows/build-binaries.yml@refs/heads/stackstate-[0-9.]+$"
		processAgentIdentity     = "^https://github.com/StackVista/stackstate-process-agent/.github/workflows/ci.yml@refs/heads/master$"
		coreStackpacksIdentity   = "^https://github.com/StackVista/core-stackpacks/.github/workflows/stackpacks-ci.yml@refs/heads/main$"
		suseStackpacksIdentity   = "^https://github.com/StackVista/suse-stackpacks/.github/workflows/stackpacks-ci.yml@refs/heads/main$"
		stackpacksIdentity       = "^https://github.com/StackVista/stackpacks/.github/workflows/stackpacks-ci.yml@refs/heads/master$"
		spotlightIdentity        = "^https://github.com/StackVista/stackstate-ailab/.github/workflows/push-scan-spotlight-image.yml@refs/heads/master$"
		kafkaupOperatorIdentity  = "^https://github.com/StackVista/kafkaup-operator/.github/workflows/kafkaup-operator.yml@refs/tags/.+$"
		otelCollectorIdentity    = "^https://github.com/StackVista/sts-opentelemetry-collector/.github/workflows/build.yaml@refs/tags/v.+$"
		rbacAgentIdentity        = "^https://github.com/StackVista/kubernetes-rbac-agent/.github/workflows/kubernetes-rbac-agent.yml@refs/heads/main$"
		sidecarInjectorIdentity  = "^https://github.com/StackVista/generic-sidecar-injector/.github/workflows/generic-sidecar-injector.yml@refs/heads/main$"
		workloadObserverIdentity = "^https://github.com/StackVista/workload-observer/.github/workflows/workload-observer.yml@refs/heads/main$"
		borgIdentity             = "^https://github.com/StackVista/suse-observability-borg/.github/workflows/ci.yml@refs/heads/main$"
		mcpIdentity              = "^https://github.com/StackVista/suse-observability-mcp-server/.github/workflows/ci.yml@refs/heads/main$"
	)

	tests := []certificateIdentityTest{
		{image: "registry.suse.com/suse-observability/clickhouse:26.8.60.11-so1", want: dockerImagesIdentity},
		{image: "quay.io/stackstate/clickhouse:26.8.60.11-so1", want: dockerImagesIdentity},
		{image: "registry.rancher.com/suse-observability/zookeeper:3.9.7-so15", want: dockerImagesIdentity},
		{image: "registry.suse.com/suse-observability/http-header-injector-proxy-init:1.0.0-so15", want: dockerImagesIdentity},
		{image: "registry.suse.com/suse-observability/hbase-master:2.5-8.4.4", want: stackGraphIdentity},
		{image: "quay.io/stackstate/tephra-server:2.5-8.4.4", want: stackGraphIdentity},
		{image: "registry.suse.com/suse-observability/stackstate-server:2.14.0-2.5", want: stackStateIdentity},
		{image: "quay.io/stackstate/stackstate-ui:2.14.0", want: stackStateIdentity},
		{image: "registry.suse.com/suse-observability/stackstate-k8s-agent:7db7a834", want: agentIdentity},
		{image: "registry.suse.com/suse-observability/stackstate-k8s-cluster-agent:7db7a834", want: clusterAgentIdentity},
		{image: "registry.suse.com/suse-observability/stackstate-k8s-process-agent:6e4283d2", want: processAgentIdentity},
		{image: "registry.suse.com/suse-observability/core-stackpacks:20261216151554-main-891ca3b", want: coreStackpacksIdentity},
		{image: "registry.suse.com/suse-observability/suse-stackpacks:platform-20261217051253-main-f8effbe", want: suseStackpacksIdentity},
		{image: "registry.suse.com/suse-observability/stackpacks:20261216150510-master-a19eecb-2_0-prime-selfhosted", want: stackpacksIdentity},
		{image: "registry.suse.com/suse-observability/spotlight:5.2.0-snapshot.255", want: spotlightIdentity},
		{image: "registry.suse.com/suse-observability/kafkaup-operator:0.0.20", want: kafkaupOperatorIdentity},
		{image: "registry.suse.com/suse-observability/sts-opentelemetry-collector:v0.0.85", want: otelCollectorIdentity},
		{image: "quay.io/stackstate/sts-opentelemetry-collector:v0.0.90-agent", want: otelCollectorIdentity},
		{image: "registry.suse.com/suse-observability/kubernetes-rbac-agent:77194729-1199-release", want: rbacAgentIdentity},
		{image: "registry.suse.com/suse-observability/generic-sidecar-injector:42992faf-1134-release", want: sidecarInjectorIdentity},
		{image: "registry.suse.com/suse-observability/workload-observer:6e64839e-1174-release", want: workloadObserverIdentity},
		{image: "registry.suse.com/suse-observability/suse-observability-borg:20261217052558-424ef613", want: borgIdentity},
		{image: "registry.suse.com/suse-observability/suse-observability-mcp:20261217032418-3b5e230d", want: mcpIdentity},
		{
			image: "registry.suse.com/suse-observability/unlisted:1.0.0",
			want:  "^https://github.com/suse-observability/unlisted/.github/workflows/release.(yml|yaml)@refs/tags/1.0.0$",
		},
	}

	testCertificateIdentities(t, tests)
}

func testCertificateIdentities(t *testing.T, tests []certificateIdentityTest) {
	t.Helper()

	for _, tc := range tests {
		t.Run(tc.image, func(t *testing.T) {
			t.Parallel()

			got, err := getCertIdentity(tc.image)

			assert.Equal(t, tc.want, got)

			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tc.wantErr)
			}
		})
	}
}

func TestWorkflowPin(t *testing.T) {
	t.Parallel()

	tests := []struct {
		image    string
		wantRepo string
		wantRef  string
		wantErr  string
	}{
		{
			image:    "ghcr.io/kubewarden/adm-controller/policy-server:v1.39.0",
			wantRepo: "kubewarden/adm-controller",
			wantRef:  "refs/tags/v1.39.0",
		},
		{
			image:    "ghcr.io/kubewarden/adm-controller/audit-scanner:v1.39.0-rc.4",
			wantRepo: "kubewarden/adm-controller",
			wantRef:  "refs/tags/v1.39.0-rc.4",
		},
		{
			image:    "ghcr.io/kubewarden/adm-controller/controller:v1.39.0-amd64",
			wantRepo: "kubewarden/adm-controller",
			wantRef:  "refs/tags/v1.39.0",
		},
		{
			image:    "registry.suse.com/suse-observability/kafkaup-operator:0.0.20",
			wantRepo: "StackVista/kafkaup-operator",
			wantRef:  "refs/tags/0.0.20",
		},
		{
			image:    "quay.io/stackstate/kafkaup-operator:0.0.21",
			wantRepo: "StackVista/kafkaup-operator",
			wantRef:  "refs/tags/0.0.21",
		},
		{
			image:    "registry.suse.com/suse-observability/sts-opentelemetry-collector:v0.0.85",
			wantRepo: "StackVista/sts-opentelemetry-collector",
			wantRef:  "refs/tags/v0.0.85",
		},
		{
			image:    "quay.io/stackstate/sts-opentelemetry-collector:v0.0.90-agent",
			wantRepo: "StackVista/sts-opentelemetry-collector",
			wantRef:  "refs/tags/v0.0.90",
		},
		{
			image: "registry.suse.com/suse-observability/clickhouse:26.8.60.11-so1",
		},
		{
			image: "ghcr.io/kubewarden/policy-server:v1.19.0",
		},
		{
			image: "rancher/rke2:v0.0.7",
		},
		{
			image:   "foo/bar",
			wantErr: "missing image tag",
		},
	}

	for _, tc := range tests {
		t.Run(tc.image, func(t *testing.T) {
			t.Parallel()

			gotRepo, gotRef, err := getWorkflowPin(tc.image)

			assert.Equal(t, tc.wantRepo, gotRepo)
			assert.Equal(t, tc.wantRef, gotRef)

			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tc.wantErr)
			}
		})
	}
}

func TestVerify(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		context context.Context //nolint
		image   string
		setup   func(*upstreamMock)
		wantErr error
	}{
		{
			name:    "Missing tag",
			context: context.TODO(),
			image:   "rancher/foo",
			wantErr: errors.New("missing image tag"),
		},
		{
			name:    "Success",
			context: context.TODO(),
			image:   "rancher/foo:v2.7.1",
			setup: func(m *upstreamMock) {
				vc := verify.VerifyCommand{
					CertVerifyOptions: options.CertVerifyOptions{
						CertIdentityRegexp: "^https://github.com/rancher/foo/.github/workflows/release.(yml|yaml)@refs/tags/v2.7.1$",
						CertOidcIssuer:     "https://token.actions.githubusercontent.com",
					},
					RekorURL:        options.DefaultRekorURL,
					CheckClaims:     true,
					HashAlgorithm:   crypto.SHA256,
					NewBundleFormat: true,
				}
				m.On("Verify", context.TODO(), vc, "rancher/foo:v2.7.1").Return(nil)
			},
		},
		{
			name:    "Return upstream error",
			context: context.TODO(),
			image:   "rancher/foo:v2.7.1",
			setup: func(m *upstreamMock) {
				vc := verify.VerifyCommand{
					CertVerifyOptions: options.CertVerifyOptions{
						CertIdentityRegexp: "^https://github.com/rancher/foo/.github/workflows/release.(yml|yaml)@refs/tags/v2.7.1$",
						CertOidcIssuer:     "https://token.actions.githubusercontent.com",
					},
					RekorURL:        options.DefaultRekorURL,
					CheckClaims:     true,
					HashAlgorithm:   crypto.SHA256,
					NewBundleFormat: true,
				}
				m.On("Verify", context.TODO(), vc, "rancher/foo:v2.7.1").Return(
					errors.New(`upstream failure`))
			},
			wantErr: errors.New(`upstream failure`),
		},
		{
			name:    "Pin workflow repository and ref",
			context: context.TODO(),
			image:   "ghcr.io/kubewarden/adm-controller/policy-server:v1.38.2",
			setup: func(m *upstreamMock) {
				vc := verify.VerifyCommand{
					CertVerifyOptions: options.CertVerifyOptions{
						CertIdentityRegexp: "^https://github.com/kubewarden/(adm-controller/.github/workflows/release.ya?ml@refs/tags/v|github-actions/.github/workflows/container-release.yml@)",
						CertOidcIssuer:     "https://token.actions.githubusercontent.com",
					},
					CertGithubWorkflowRepository: "kubewarden/adm-controller",
					CertGithubWorkflowRef:        "refs/tags/v1.38.2",
					RekorURL:                     options.DefaultRekorURL,
					CheckClaims:                  true,
					HashAlgorithm:                crypto.SHA256,
					NewBundleFormat:              true,
				}
				m.On("Verify", context.TODO(), vc, "ghcr.io/kubewarden/adm-controller/policy-server:v1.38.2").Return(nil)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := new(upstreamMock)
			sut := &Verifier{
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
