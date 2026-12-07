# Manual candidate validation

This workflow validates a candidate commit in `tmgleitsmann/excalidraw` without running candidate code on the CI host. Both jobs use the same repository, **not** the same ref: control code must be independently reviewed on protected `master`; the candidate must be a different descendant, at the tip of one `droid/*` branch. The driver rejects changes outside app/package source and a new focused test, including changes to the workflow or validation driver.

## Control setup

These files alone do not authorize or activate a run. Before any setup branch, push or PR, a maintainer must verify protected control refs, required review and all effective workflow, app, webhook and preview triggers. Do not disable unrelated CI. Do not grant a shared or self-hosted Actions runner access to a public fork.

The Actions workflow accepts **only manual dispatch** on protected `master` with `permissions: {}`. It runs on the GitHub-hosted `ubuntu-24.04` disposable Linux x64 VM, not on a repository runner. Its only executable downloaded from Git is `.github/validation/validate.py` from the verified control commit. Anonymous Git fetch and an independently pinned file hash precede Python execution; candidate scripts never bootstrap the host. The external dispatcher and authenticated reader must pin the numeric workflow, expected actor, repository ID `1487433005`, control commit and exact intent. PR workflows or other branches cannot supply valid receipts.

Trusted administrators set four **nonsecret** repository configuration variables, never from a candidate, ticket or workflow input:

- `VALIDATION_CONTROL_SHA`: the full reviewed commit, currently at protected `master`.
- `VALIDATION_DRIVER_SHA256`: the SHA-256 of the driver bytes from that commit.
- `VALIDATION_ACTOR_ID`: numeric ID of the authorized dispatch principal.
- `VALIDATION_IMAGE`: a single signed and independently verified immutable validator digest at `ghcr.io/tmgleitsmann/excalidraw-validation@sha256:…`. Verify provenance before setting this value. GitHub must be able to read it anonymously. No registry credential or package publishing permission belongs in the job.

Buildkite's static definition lives at `.buildkite/validation.yml`. Install it in pipeline settings, **not** through repository pipeline upload. Bind the pipeline repository to this fork, submit the reviewed `master` commit as the build's control commit, and configure an isolated one-job Linux agent for the designated queue. A trusted owner installs `validate.py` at `/opt/ticket-validation/ci/validate.py`, `buildkite-checkout` as the global agent checkout hook, and root-owned `/etc/ticket-validation/pins.json`. The pin keys are `control_sha`, `driver_sha256`, `control_repository`, `control_branch`, `github_repository_id` (decimal string), `buildkite_pipeline_id`, `buildkite_organization_slug` and `image`. Both providers require the same verified driver and image. Check effective access to build creation, triggers, retries and hooks before registering any agent or unpausing dispatch. No live values are supplied here.

## Job contract

The four fields in `contract.json` are the full candidate SHA, one new test path, a previously approved full-case-name SHA-256, and a unique opaque request ID for the provider. Put them in Actions `inputs` or Buildkite build `meta_data`. Never put personal information in names, commits or tests. Only accept a successful original job and one v2 receipt from its authenticated provider log, for the expected repository, control SHA, workflow or pipeline, provider intent, candidate SHA, test and case hash.

Before validation, rootless Podman must support seccomp, cgroups v2 and resource enforcement. A trusted, credential-free builder can use `build-image.py --help` and `Containerfile` with the verified pinned Node 22.x ≥22.13 base, pnpm 11.28.12 and independently audited baseline manifest/lock digests. The build does not push an image. Preload the verified digest for Buildkite. On GitHub the host pulls that public digest with an empty auth file. Verify the image fits the runner's available disk. No privileged fallback is permitted.

The driver verifies Git ancestry, rejects symlinks and streams only regular blobs to a fresh inspected container. The immutable image checks its actual UID, mounts, network, cgroups and seccomp before consuming the source. It runs a frozen **offline** install, the single reviewed regression from Vitest JSON evidence and `CI=true pnpm test:all`. The job suppresses candidate output. A missing pin, unprotected or moved control ref, different case, unavailable image, missing storage, or failed isolation check produces no usable receipt.

## Offline conformance

Using Python 3.10+, test-only PyYAML 6.0.3, Git and Node, run `python3 -m unittest discover -s .github/validation -p 'test_ci*.py' -v`. Tests use harmless local Git and stage/runtime fixtures; they do not contact either provider. Actual VM capacity, signed image, rootless runtime and provider settings still need separately authorized acceptance before processing any candidate.
