# SLSA statement

- **Mode:** S (source build). Upstream [pi-hole/FTL](https://github.com/pi-hole/FTL) and
  [pi-hole/web](https://github.com/pi-hole/web) are public EUPL-1.2 source. DHI has no pihole image (Mode W impossible:
  `dhi.io/v2/pihole/tags/list` and `.../pi-hole/tags/list` return 404 with a valid token, 2026-11-30). Mode R (repackaging
  upstream's release binary) is strictly weaker: the release asset has only a `.sha1`, and `gh attestation verify` finds no
  attestation because upstream's attest step is skipped on release runs.
- **SLSA claim:** Designed for L3, not observed: no image has been published and verified yet.
  Publishing runs only from `main`, so nothing is observable until the first pull request merges. The callers pin central `v0.3.0`.
- **Upstream assurance (observed 2026-11-30, tags re-checked 2026-12-22):**
  - FTL, web and the container packaging are unsigned: lightweight tags, release commits signed only by GitHub's web-flow,
    no SLSA provenance on release binaries. Source integrity is "pinned commit" (`APP_COMMIT`, `WEB_COMMIT`, and `CORE_COMMIT`
    for `pi-hole/pi-hole`, cloned in the build stage and not shipped); the build fails
    if any of these tags stops resolving to its commit. Upstream makes no SLSA claim for the artifacts.
  - Upstream's own image `pihole/pihole` carries unsigned BuildKit provenance, runs as root with bash, curl, git and apk, and
    downloads components with unpinned `ADD`s. None of that is reused here.
  - DHI base images (`alpine-base:3.24-dev`, `static:20261020-musl-alpine3.24`) are checked on every build against their SLSA
    Build L3 provenance and VSA (`verify-bases` job summary). The static libraries FTL links come from the DHI signed apk repo
    inside that build stage.
- **Why not a higher mode:** Mode S is the highest. Rebuilding replaces upstream's builder (an undigested `alpine:3.23` tag,
  library tarballs fetched without checksums, an unpinned `git clone`) with signed, provenance-bearing inputs.
- **Build inputs beyond the pinned commits:** the Alpine library packages are installed unpinned from the signed DHI index
  (known-defects KD-001); `scripts/xxd.pl` replaces the missing `xxd` (KD-005). No language package registry is used.
- **Patch automation:** not observed on this repository (central Renovate takes it on once `hardening.yaml` is on `main`).
  The source pins are annotated for it (KD-009).
- **Deviations:** none from STANDARD.md checked rules; see [known-defects.md](known-defects.md) for gaps.

Signing and attestation happen only inside `D10Scot/hardened-images/.github/workflows/publish-image.yml`,
on GitHub-hosted runners, keyless via GitHub OIDC. This repository can influence the build only
through the declared inputs of that workflow.
