# workflow-plugin-compute-network

Public network provider contracts and conformance helpers for Workflow Compute.

This plugin owns reusable network-provider descriptor, sidecar protocol, and
conformance evidence shapes for captive, P2P, Tor, and tailnet-style providers.
The Workflow Compute host continues to own product admission, leases,
authorization, signed session issuance, daemon launch policy, audit storage,
kill directives, package rollout, and managed-product UX.

## Packages

- `network`: provider descriptors, sidecar prepare/close DTOs, provider evidence
  validation, and conformance helpers.
- `transport`: concrete conformance adapters and artifact emission for captive,
  P2P, Tor, and tailnet provider modes.

`network-providers.json` publishes the contract descriptors referenced from
`plugin.json` through `networkProvidersRef`.

## Conformance CLI

The plugin binary can emit sanitized conformance artifacts without requiring a
Workflow Compute host:

```sh
workflow-plugin-compute-network conformance --mode p2p --artifact out/p2p.json
workflow-plugin-compute-network conformance --mode captive --artifact out/captive.json
workflow-plugin-compute-network conformance --mode tor --artifact out/tor.json
workflow-plugin-compute-network conformance --mode tailnet --artifact out/tailnet.json
```

P2P conformance starts a separate local content-server process and transfers
content over HTTP using bounded signed peer identity evidence. Captive
conformance verifies direct, relay, and offline modes deny destinations by
default and leave no residue. Tor and tailnet conformance emit explicit
unsupported evidence when the required local daemon or tool is unavailable, and
unsupported evidence never advertises peers, destinations, or content peers.

For external multi-node validation, run a content peer separately and pass its
bounded identity into P2P conformance:

```sh
workflow-plugin-compute-network conformance \
  --mode p2p \
  --artifact out/p2p-external.json \
  --external-peer-id peer-source-external \
  --external-peer-base-url https://peer.example.invalid \
  --external-peer-content-ref content://inputs/external-p2p-smoke \
  --external-peer-identity-sha256 sha256:<64-hex> \
  --external-peer-expected-sha256 sha256:<64-hex> \
  --external-peer-multi-node
```

External peer mode fetches the supplied peer endpoint, binds the supplied peer
id and identity into the signed P2P session policy, and records
`external_peer=true` in the transfer proof. `--external-peer-multi-node` should
only be set by a caller that has separately verified the peer is running on a
distinct node. The host still owns peer admission, signed session issuance,
routing policy, topology verification, and artifact redaction.

Captive conformance can also record a caller-supplied topology evidence
reference when the host has separately verified the captive checks ran across
distinct nodes:

```sh
workflow-plugin-compute-network conformance \
  --mode captive \
  --artifact out/captive-external.json \
  --captive-topology-ref workflow-run:<run-id>/task:<task-id> \
  --captive-external-multi-node
```

The plugin records `external_multi_node=true` in the captive proof only when
the caller supplies `--captive-external-multi-node`; it does not infer topology
from the local host. The topology reference is a bounded, sanitized pointer to
host-owned evidence, not a verifier credential or raw endpoint.

## Verification

```sh
GOWORK=off go test ./... -count=1
GOWORK=off go vet ./...
workflow-plugin-compute-network conformance --mode p2p --artifact out/p2p.json
workflow-plugin-compute-network conformance --mode captive --artifact out/captive.json
```

Unsupported evidence prevents false capability advertisement; it does not
complete a supported Tor or tailnet claim.

## Release preflight

For the next dependency-only release, the proposed tag is `v0.4.4`.
This adopts Compute Core v0.10.0 without advertising or enabling its optional
lease-attempt binding. The network provider contracts, runtime capability
advertisement, and installed plugin compatibility constraints are unchanged.
Host-owned negotiation, lease state, authorization, and artifact binding require
separate qualification before activation.
The checked-in plugin and binary use the development sentinel `0.0.0`;
GoReleaser stamps the manifest and executable from the actual tag. Do not
pre-stamp the checked-in manifest or change its compatibility constraints.

Before creating a new tag, qualify the candidate with the same checks as CI
using the pinned released wfctl (currently v0.95.1):

```sh
GOWORK=off go build ./...
GOWORK=off go test ./... -v -race -count=1
GOWORK=off go vet ./...
jq -e '.name == "workflow-plugin-compute-network" and .version == "0.0.0"' plugin.json >/dev/null
wfctl plugin validate-contract .
wfctl plugin validate-contract --for-publish --tag v0.4.4 .
```

Repeat the sentinel and tag-specific checks on the exact signed, CI-green merge commit before
creating that tag. Confirm the tag does not already exist. The normal release
workflow stamps v0.4.4, verifies the host-native binary against the stamped
manifest, and publishes the release only on success. This preflight is not a
published release or a host/network admission qualification.
