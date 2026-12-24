# Verifying this image

The signer is the central reusable workflow, called from this repository's `main` branch.

Expected identity (what the commands below check):

- Certificate SAN: `https://github.com/D10Scot/hardened-images/.github/workflows/publish-image.yml@<40-hex commit>`, the central commit pinned in `.github/workflows/build.yml` when the digest was built.
- Issuer: `https://token.actions.githubusercontent.com`
- Source repository: `D10Scot/pihole-hardened`
- Source ref: `refs/heads/main`
- Runner: GitHub-hosted (`--deny-self-hosted-runners`)

```bash
IMAGE=ghcr.io/d10scot/pihole
DIGEST=$(docker buildx imagetools inspect "${IMAGE}:latest" --format '{{json .Manifest}}' | jq -r .digest)

# 1. Signature - signer is the central reusable workflow, called from the main branch of this repo
cosign verify "${IMAGE}@$DIGEST" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/D10Scot/hardened-images/\.github/workflows/publish-image\.yml@[0-9a-f]{40}$' \
  --certificate-github-workflow-repository D10Scot/pihole-hardened \
  --certificate-github-workflow-ref refs/heads/main

# 2. SLSA provenance - L3 shape, the signer workflow differs from the source repo
gh attestation verify "oci://${IMAGE}@$DIGEST" \
  --repo D10Scot/pihole-hardened \
  --signer-workflow D10Scot/hardened-images/.github/workflows/publish-image.yml \
  --source-ref refs/heads/main \
  --deny-self-hosted-runners

# 3. SBOM, per platform digest
P=$(docker buildx imagetools inspect "${IMAGE}@$DIGEST" --format '{{json .Manifest}}' | jq -r '.manifests[]|select(.platform.architecture=="amd64").digest')
gh attestation verify "oci://${IMAGE}@$P" --repo D10Scot/pihole-hardened \
  --signer-workflow D10Scot/hardened-images/.github/workflows/publish-image.yml \
  --predicate-type https://spdx.dev/Document/v2.3
```
(Identity strings were sampled from a published image; see the central STANDARD 8.2.)

To verify a DHI base one level down, see the `verify-bases` job summary of any build, or run
`cosign verify dhi.io/<repo>@<attestation digest> --key keys/dhi.pub` using the key committed in
`D10Scot/hardened-images`.
