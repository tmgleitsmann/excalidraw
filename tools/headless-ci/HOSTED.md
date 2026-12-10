# Headless diagnosis on GitHub Actions

The provider owns the test verdict. This workflow accepts a private controller’s signed grant for a specific named test failure. Its report separates what the test observed from a possible explanation, cites code at the tested SHA, and suggests a check that could disprove the explanation. It does not change the branch or report a new test status.

## What runs

- A pull request changing the diagnosis workflow or its tools runs a **credential-free preflight**. It verifies the official `@factory/cli-linux-x64@1.29.0` tarball and ELF, checks isolation, version and supported model flags, and verifies with the real `--list-tools` output that only `Read` is allowed. It does not run an inference prompt or test the product.
- On the protected default branch, the authorized controller can dispatch a **primary** job. The job publishes its temporary public key. A separate **carrier** dispatch publishes the controller’s signed, encrypted evidence for that exact primary job. The primary verifies and decrypts it and consumes one local claim. Neither an empty tick nor a green result warrants a dispatch. Only the controller authenticates the original CI evidence and reserves a revision; neither PR text nor a public run status grants inference.
- The primary runs managed `gpt-5.4` with `--reasoning-effort high` and `--only-tools Read` on the GitHub runner. It provides only the minimized packet and control files. Linux mount/PID/network namespaces separate the model from the checkout, private transport state, and GitHub token. Landlock permits the runtime’s own `/proc/self/maps` for Bun startup, not process environments or process memory. A missing prerequisite fails closed. The whole job has five minutes, with at most one native diagnosis and no inference retry. A timeout is **not** a financial ceiling; this code neither sets nor changes account billing.
- The model’s answer is untrusted. The primary checks the failure IDs, same-run source lines, confidence and size. The only result artifact is a signed encrypted response. The private controller validates that response and checks that the original revision is still eligible before delivering it once. No user, private ticket or session identifier belongs in a public dispatch.

## Deployment prerequisites

Preflight and diagnosis use the same GitHub-hosted Ubuntu 26.04 x64 image, with the distribution’s Bubblewrap package and AppArmor policy. Do not disable host security policy to make the preflight pass. The credential-free preflight prints stage names, not native output or environment values.

Publishing the files does not enroll an issuer or operate a listener. Configure repository variables `HEADLESS_CONTROL_SHA` (reviewed protected master commit) and `HEADLESS_ACTOR_ID` (sole dispatcher). Limit the GitHub environment `headless-diagnosis` to protected master. Only this environment may supply `HEADLESS_ENROLLMENT` and the dedicated inference-only `HEADLESS_FACTORY_KEY`. Never use a repository-wide model key in a public same-repository PR workflow. No proof of a configured secret, successful model authentication, or live egress follows from a green preflight.

`HEADLESS_ENROLLMENT` is private JSON: `repository`, `branch`, `workflow_sha`, integer `repository_id`, `workflow_id`, `actor_id`, `issuer_public_b64`, and `issuer_fingerprint`. The issuer’s secret signing/decryption key remains outside GitHub. Repository variables and enrollment must agree with GitHub’s run and ref. **Any new master commit stops admissions**, even if unrelated to these tools. The private controller must report that hold to the operator. After reviewing the exact protected diff, the operator updates the controller pin, `HEADLESS_CONTROL_SHA` and enrollment together; do not automatically trust the new tip, move the old grant or rerun an ambiguous dispatch. The account's existing limits and dedicated key remain under operator control.

`workflow_dispatch` accepts four strings: `mode` (`primary` or `publish-grant`), `nonce` (32 random lowercase hex), `primary_id` and `envelope`. For a primary, the last two are empty. For a carrier, supply the numeric original ID and size-bounded ciphertext. The public, single-member ZIP artifacts are `headless-challenge` (`challenge.json`), `headless-grant-<primary_id>` (`grant.pgp`) and `headless-result` (`result.pgp`); retention is one day. Do not upload private directories or print a packet, key, model transcript or decrypted result.

The signed grant’s `authority` has exactly `version: 1`, `purpose: verified-test-diagnosis`, `model: gpt-5.4`, `reasoning_effort: high`, integer UTC `not_after` (future and within 300 seconds), `coordinator_evidence_sha256` and `wire_packet_sha256`. Both digest fields use the complete packet and compact, sorted, ASCII-escaped JSON, including non-ASCII test names. A grant is not a trusted source by itself: issuer admission, server-side Run/PR/SHA checks and durable one-use delivery are still required.

## Run the no-key checks locally

On Linux x86-64 with Python 3.11+, `cc`, `bwrap`, working user namespaces and Landlock:

```sh
python3 -IB tools/headless-ci/runner/native.py preflight
python3 -IB -m unittest discover -s tools/headless-ci/runner -p 'test_hosted.py' -v
python3 -IB -m unittest discover -s tools/headless-ci -p 'test_sealed_transport.py' -v
```

The first command downloads the pinned public CLI package without running installer scripts. No credential is needed; the native binary has no external network route in this check. The tests use generated or synthetic data, not a live provider failure.
