<p align="center">
  <img src="docs/assets/logo.svg" width="120" alt="Quorum logo">
</p>

# Quorum

**English** · [Português](README.pt-BR.md)

[![Docs](https://img.shields.io/badge/docs-GitHub%20Pages-7b42bc?logo=materialformkdocs&logoColor=white)](https://martinez1991.github.io/quorum-sec-scan/)
[![Deploy docs](https://github.com/Martinez1991/quorum-sec-scan/actions/workflows/docs.yml/badge.svg)](https://github.com/Martinez1991/quorum-sec-scan/actions/workflows/docs.yml)

📚 **Full documentation:** <https://martinez1991.github.io/quorum-sec-scan/> (source in [`docs/`](docs/)).

> Consensus security scanning. Run a pool of open-source scanners, correlate the
> findings they agree on, and get one report that tells you **how many and which**
> tools detected each issue — plus a confidence score derived from that consensus.

Quorum is **not another scanner**. It is the lightweight correlation + consensus
layer on top of the scanners you already trust (Trivy, Grype, Checkov, KICS,
Dockle, Kubescape). It is **CLI/Docker only — no panel, no daemon** — built to
run inside a CI/CD pipeline and gate a build via exit code.

```
target ─▶ orchestrator ─▶ [trivy|grype|checkov|kics|dockle|kubescape]
                          └▶ normalize ▶ resolve aliases ▶ correlate ▶ score ▶ report (SARIF/JSON/XML)
```

See [DESIGN.md](DESIGN.md) for the full data model, correlation matrix, and
consensus math.

---

## Why

Different scanners find overlapping-but-not-identical issues and report them in
incompatible shapes. Run three tools and you get three reports, duplicate
findings, and no signal about which findings are *corroborated*. Quorum
normalizes everything to one canonical model, merges equivalent findings across
tools, and surfaces consensus:

```json
{
  "title": "S3 bucket sem bloqueio de acesso público",
  "severity": "HIGH",
  "detectedBy": ["checkov", "trivy"],
  "detectionCount": 2,
  "confidence": 0.81
}
```

Guiding principle: **false split > false merge.** When in doubt, Quorum keeps
findings separate and flags them `unmapped` — a wrong merge hides risk.

---

## Install

### Docker (recommended)

```bash
# Self-contained image with every scanner bundled:
docker run --rm -v "$PWD:/work" ghcr.io/martinez1991/quorum-sec-scan:full \
  scan . --type repo --format sarif --output /work/quorum.sarif --fail-on high

# Slim image (orchestrator only — bring your own scanners on PATH):
docker run --rm -v "$PWD:/work" ghcr.io/martinez1991/quorum-sec-scan:slim scan . --type repo
```

> **Mind the bind mount.** The source has to be mounted at `/work` — note the
> colon in `host:container`. On Windows the path separator and the volume
> separator are both easy to confuse:
>
> ```bat
> REM cmd.exe — the ":" before /work is required, NOT a slash:
> docker run --rm -v "%cd%:/work" ghcr.io/martinez1991/quorum-sec-scan:full scan . --type repo
> ```
> ```powershell
> # PowerShell:
> docker run --rm -v "${PWD}:/work" ghcr.io/martinez1991/quorum-sec-scan:full scan . --type repo
> ```
>
> A malformed mount (e.g. `-v "%cd%/work"`) scans an empty `/work` and reports
> **0 findings** for everything — a false negative, not a clean bill of health.
> When run from the image, the bundled crosswalk at `/opt/quorum/crosswalk` is
> auto-detected, so `--crosswalk` is optional (pass it to use your own mappings).

#### Scanning a container image

When Quorum runs **inside** the `:full` container, the scanners look for the
image via the container's own runtime — they cannot see images in your **host**
Docker daemon unless you share its socket. To scan a locally built image, mount
the Docker socket:

```bash
docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  ghcr.io/martinez1991/quorum-sec-scan:full \
  scan my-app:1.2.3 --type image --fail-on high
```

Without the socket, trivy/grype/dockle fail with *"unable to find the specified
image"* and fall back to pulling `docker.io/library/my-app` (which usually does
not exist). Alternatives that need no socket:

- **Scan an image pulled from a registry** (the scanners pull it themselves):
  `scan ghcr.io/org/app:tag --type image`.
- **Scan an image tarball**: `docker save my-app:1.2.3 -o img.tar`, mount it, and
  point trivy at it — note the current adapters pass the ref verbatim, so a tar
  path works only with tools that accept it directly; the socket mount above is
  the supported path for local images.

> In the [GitHub Action](action.yml) the socket is **auto-mounted for `type: image`**,
> so scanning a just-built image works without extra config (opt out with
> `docker-socket: "off"`):
>
> ```yaml
> - uses: Martinez1991/quorum-sec-scan@v0
>   with: { target: "my-app:${{ github.sha }}", type: image, fail-on: high }
> ```

Published tags (built and pushed to GHCR by the [release workflow](.github/workflows/release.yml) on every `v*` tag):

| Tag | Image | Platforms |
|-----|-------|-----------|
| `:latest`, `:full`, `:<version>` | all scanners bundled (self-contained CI image) | `linux/amd64` |
| `:slim`, `:<version>-slim` | orchestrator only | `linux/amd64`, `linux/arm64` |

All images are **signed keylessly with [cosign](https://github.com/sigstore/cosign)**
via the GitHub OIDC identity (no keys to manage). Verify before use:

```bash
cosign verify ghcr.io/martinez1991/quorum-sec-scan:slim \
  --certificate-identity-regexp \
    "https://github.com/Martinez1991/quorum-sec-scan/.github/workflows/release.yml@.*" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Each image also ships a **SLSA build-provenance attestation** (who/what/where it
was built) pushed to GHCR alongside the signature. Verify it with the GitHub CLI:

```bash
gh attestation verify oci://ghcr.io/martinez1991/quorum-sec-scan:full \
  --repo Martinez1991/quorum-sec-scan
```

### Native binary

Download the archive for your OS/arch from the [Releases](https://github.com/Martinez1991/quorum-sec-scan/releases)
page (built by GoReleaser; bundles the default crosswalk). Each release ships a
`checksums.txt` plus a keyless cosign signature (`checksums.txt.sig` /
`.pem`) you can verify with `cosign verify-blob`. The binaries also carry a SLSA
provenance attestation — verify any archive with
`gh attestation verify quorum_<ver>_<os>_<arch>.tar.gz --repo Martinez1991/quorum-sec-scan`.

### Advisory knowledge pack

The remediation templates and the digest-pinned OWASP corpus (`knowledge/`,
`crosswalk/`) also get a **SLSA build-provenance attestation** each release, so
you can verify a pack file independently of the image:

```bash
gh attestation verify knowledge/owasp/corpus.yaml --repo Martinez1991/quorum-sec-scan
```

### From source

```bash
go build -o quorum ./cmd/quorum     # or: make build
./quorum list-scanners
```

Go 1.26+. The orchestrator shells out to whichever scanner binaries are on
`PATH`; missing ones are reported as `unavailable` and skipped (the scan never
fails just because a tool is absent).

---

## Usage

```
quorum scan <target> \
  --type image|repo|k8s \          # inferred if omitted (existing path → repo, else image)
  --scanners trivy,grype,checkov \ # default: all that support the target
  --format sarif|json|xml \        # default: sarif
  --output report.sarif \          # default: stdout
  --fail-on high \                 # exit 1 if any finding is >= this severity
  --min-severity medium \          # drop findings below this severity from report/gating
  --baseline .quorumignore \       # suppress accepted findings (by fingerprint/key)
  --crosswalk ./crosswalk \        # directory of rule→control mappings
  --cache ~/.cache/quorum/aliases.json \
  --metrics quorum.prom \          # write Prometheus text-format metrics (telemetry)
  --log-format text|json \         # progress logs on stderr (json = one object per line)
  --timeout 5m \                   # per-scanner timeout
  --offline \                      # skip OSV alias lookups
  --quiet
```

Examples:

```bash
# SCA consensus over a container image, gate on CRITICAL:
quorum scan myimage:1.2.3 --type image --scanners trivy,grype --fail-on critical

# IaC consensus over a Terraform repo, SARIF for GitHub code scanning:
quorum scan . --type repo --format sarif -o quorum.sarif

# Kubernetes posture, JSON for further processing:
quorum scan ./k8s --type k8s --format json -o quorum.json
```

### Baseline (accepting known findings)

To adopt `--fail-on` in CI you need a way to accept findings you've triaged.
Put one fingerprint or correlationKey per line in a baseline file (default
`.quorumignore`); matching findings are suppressed from the report and the gate.
`#` starts a comment.

```
# .quorumignore — accepted risks (reviewed 2026-06-21)
2f1a…e9c4              # CVE-2021-… in apk-tools, not reachable
MISCONFIG|main.tf|aws_s3_bucket|AVD-AWS-0089   # logging handled centrally
```

Fingerprints come straight from the report (`partialFingerprints["quorum/v1"]`
in SARIF, `fingerprint` in JSON). Suppressed counts are always logged — a
suppressed finding is still reported as suppressed, never silently dropped.

### Exit codes

| Code | Meaning |
|------|---------|
| `0`  | Success (or no finding met `--fail-on`) |
| `1`  | A finding met or exceeded `--fail-on` (build gate) |
| `2`  | Usage or runtime error |

---

## What it does, stage by stage

1. **Scan** — supported adapters run in parallel with a per-scanner timeout.
2. **Normalize** — every tool's output becomes a canonical `Finding` (one
   severity scale, PURLs for packages, AVD/CIS/category for controls).
3. **Resolve aliases** (VULN only) — Grype's `GHSA-…` and Trivy's `CVE-…` for
   the same bug are unified via finding-local aliases → local cache → OSV.dev
   (CVE preferred). Network failures degrade gracefully.
4. **Correlate** — findings are grouped by a deterministic, per-type
   `correlationKey` (`DESIGN §6`). Unresolvable controls stay isolated.
5. **Score** — each group gets a `detectionCount` and a `confidence` 0..1 that
   weighs engine diversity, severity, and authoritative confirmation — not raw
   count (three linters on one line ≠ strong signal).
6. **Report** — SARIF (primary), JSON, or XML.

> **Interpreting `multi-detected`.** A finding is multi-detected only when *more
> than one engine catalogs the same thing*. Two engines corroborate only within a
> shared domain — VULN is shared by **grype + trivy**; MISCONFIG by **checkov +
> kics + trivy**; K8S posture is **kubescape**-only; image hardening **dockle**-only.
> So a low multi-detected count is usually **coverage divergence, not a bug**: on
> a repo, `grype` (walks the tree) and `trivy fs` (lockfile-driven) often catalog
> *different* dependency sets, so many VULN findings have no counterpart to
> corroborate. When both engines do see the same package, they always merge —
> e.g. a `package-lock.json` with a vulnerable `lodash` yields `detectionCount: 2`
> on every shared CVE (grype's `GHSA-…` and trivy's `CVE-…` are unified by alias
> resolution). To raise corroboration, make both engines see the same inputs
> (committed lock files, same target).

---

## Scanners

| Adapter | Type | Targets | Notes |
|---------|------|---------|-------|
| `trivy` | VULN, MISCONFIG, SECRET | image, repo, k8s | speaks AVD natively |
| `grype` | VULN | image, repo | aliases via `relatedVulnerabilities` |
| `checkov` | MISCONFIG | repo, k8s | crosswalked to AVD |
| `kics` | MISCONFIG | repo, k8s | crosswalked to AVD |
| `terrascan` | MISCONFIG | repo, k8s | Tenable IaC policies (baked for offline) |
| `tfsec` | MISCONFIG | repo, k8s | emits AVD ids → correlates with Trivy; deprecated upstream |
| `regula` | MISCONFIG | repo, k8s | OPA-based (Fugue) IaC rules |
| `conftest` | MISCONFIG | repo, k8s | policy-as-code — runs **your** Rego from `./policy` |
| `dockle` | IMG_HARDENING | image | CIS-DI controls (single-engine — no peer for consensus yet) |
| `kubescape` | K8S_POSTURE | k8s | control posture |
| `polaris` | K8S_POSTURE | k8s | Fairwinds best-practices |
| `kube-score` | K8S_POSTURE | k8s | manifest static analysis |

`quorum list-scanners` prints what is registered.

> **Open-source engines only.** Quorum bundles the **OSS** builds of these tools
> (e.g. Checkov, not Prisma Cloud/Bridgecrew). A commercial console like Prisma
> runs the *enterprise* Checkov — proprietary policy packs plus SCA/secret/license
> checks unlocked by an API key — so it will legitimately surface **more** findings
> than the OSS engine Quorum runs. Quorum's value is *consensus across the OSS
> tools you can run anywhere*, not parity with a licensed platform. To widen OSS
> coverage: keep the image current (newer Checkov ships more policies) and add a
> custom [crosswalk](#customizing-the-crosswalk) so more rules correlate.

### Passing extra arguments to a scanner

Each adapter appends the value of `QUORUM_<SCANNER>_ARGS` to the tool's command
line, so you can enable extra frameworks/checks — or connect Checkov to a
platform to unlock enterprise policies — without changing Quorum. The variable
is split shell-style (whitespace, honoring quotes).

| Variable | Applies to |
|----------|-----------|
| `QUORUM_TRIVY_ARGS` | trivy |
| `QUORUM_GRYPE_ARGS` | grype |
| `QUORUM_CHECKOV_ARGS` | checkov |
| `QUORUM_KICS_ARGS` | kics |
| `QUORUM_DOCKLE_ARGS` | dockle |
| `QUORUM_KUBESCAPE_ARGS` | kubescape |

```bash
# Unlock Prisma Cloud / Bridgecrew policies through the bundled OSS Checkov,
# and scan extra frameworks:
docker run --rm -v "$PWD:/work" \
  -e QUORUM_CHECKOV_ARGS="--bc-api-key $PRISMA_API_KEY --repo-id org/repo --framework terraform,secrets" \
  ghcr.io/martinez1991/quorum-sec-scan:full \
  scan . --type repo --fail-on high
```

The args are operator-controlled (same trust level as the rest of the command);
Quorum passes them through verbatim.

In the [GitHub Action](action.yml) these are exposed as inputs — `trivy-args`,
`grype-args`, `checkov-args`, `kics-args`, `dockle-args`, `kubescape-args` — plus
`docker-socket: true` to scan an image from the runner's Docker daemon:

```yaml
- uses: Martinez1991/quorum-sec-scan@v0
  with:
    target: .
    type: repo
    checkov-args: --bc-api-key ${{ secrets.PRISMA_API_KEY }} --repo-id org/repo
    fail-on: high
```

- **SARIF** (primary) — uses `partialFingerprints` (`quorum/v1` = `sha256(correlationKey)`)
  so GitHub code scanning / DefectDojo dedupe the same finding across runs for
  free. `properties.detectedBy/detectionCount/confidence` carry the consensus.
- **JSON** — a direct dump of merged findings plus a per-scanner run summary and
  severity rollup.
- **XML** — same structure serialized for legacy/JUnit-like pipelines.

Every report includes per-scanner **status** (`ran`/`skipped`/`unavailable`/
`error`/`timeout`). *"0 findings" is not proof of safety* — it could mean no
scanner ran. Quorum makes that explicit.

---

## Customizing the crosswalk

IaC/K8s misconfigs only correlate when each engine's rule id maps to a shared
canonical control. Mappings live in YAML under `--crosswalk` (default
`./crosswalk`, bundled at `/opt/quorum/crosswalk` in the Docker images):

```yaml
- canonicalControl: AVD-AWS-0086
  category: public-access
  cwe: CWE-732
  title: "S3 bucket without public-access block"
  ids:
    checkov: [CKV_AWS_53, CKV_AWS_54]
    kics:    ["a2c... (S3 Bucket Allows Public ACL)"]
    trivy:   [AVD-AWS-0086]
```

Add files for more clouds/controls; everything under the directory is merged.
A rule with no mapping is **not guessed** — its finding stays isolated and is
flagged `unmapped`. Shipped hubs: **AVD** for IaC (`crosswalk/{aws,azure,gcp}.yaml`,
covering common S3/IAM/RDS, Azure Storage and GCP bucket/firewall controls across
trivy/checkov/kics/terrascan/regula) and **Kubescape C-ids** for K8s posture
(`crosswalk/k8s.yaml`, kubescape↔polaris↔kube-score). tfsec self-maps (native AVD).

> Every mapping shipped here was **derived from real scanner output** on demo
> Terraform/k8s (`false split > false merge`) — but verify against the official
> catalogs before production use, and expand with your own overlaps.

---

## CI/CD

On GitHub, the quickest path is the bundled action — it runs the signed
`quorum:full` image (cosign-verified by default) so there are no scanners to
install:

```yaml
- uses: Martinez1991/quorum-sec-scan@v0 # ships from v0.2.1; pin by @<sha> in production
  with:
    target: .
    type: repo
    fail-on: high
```

### Scan targets — `type: image | repo | k8s`

The same action scans three target kinds; set `type` (or omit it to let Quorum
infer: an existing path ⇒ `repo`, otherwise ⇒ `image`).

```yaml
# repo — IaC + SCA over the checked-out source tree (Terraform, Dockerfile, deps…)
- uses: Martinez1991/quorum-sec-scan@v0
  with:
    target: .
    type: repo
    fail-on: high

# image — a container image (SCA + image hardening). The Docker socket is
# auto-mounted for image scans, so a locally-built tag works.
- uses: Martinez1991/quorum-sec-scan@v0
  with:
    target: "my-app:${{ github.sha }}"
    type: image
    fail-on: critical

# k8s — Kubernetes manifests (posture: Kubescape + Polaris + kube-score)
- uses: Martinez1991/quorum-sec-scan@v0
  with:
    target: ./deploy/k8s
    type: k8s
    fail-on: high
```

See [action.yml](action.yml) for all inputs (`scanners`, `min-severity`,
`baseline`, `offline`, …) and outputs (`output-file`, `exit-code`).

### Advisory layer in CI (`advice: true`)

The advisory layer is opt-in and **presentation-only** — it never changes the
consensus, the fingerprints, or the gate (`fail-on`).

**Phase 0 + Phase 2 — deterministic, no model (works on any runner).** Attaches
curated remediation templates + OWASP references, and RAG retrieval from the
bundled digest-pinned OWASP corpus (lexical). Just add `advice: true`:

```yaml
- uses: Martinez1991/quorum-sec-scan@v0
  with:
    target: .
    type: repo
    fail-on: high
    advice: "true" # remediation templates + OWASP refs + RAG corpus (no AI)
```

**Phase 1 — local LLM recommendations + verified fixes (opt-in, needs a model).**
Point the action at an on-host OpenAI-compatible endpoint (e.g. Ollama). The
action adds the host-gateway mapping, so the default endpoint
`http://host.docker.internal:11434/v1` reaches a model published on the runner:

```yaml
- name: Start a local model (Ollama)
  run: |
    docker run -d --name ollama -p 11434:11434 ollama/ollama
    for i in $(seq 1 30); do curl -sf http://localhost:11434/api/tags >/dev/null && break; sleep 2; done
    docker exec ollama ollama pull qwen2.5-coder:7b

- uses: Martinez1991/quorum-sec-scan@v0
  with:
    target: .
    type: repo
    fail-on: high
    advice: "true"
    advice-provider: local
    advice-model: qwen2.5-coder:7b
    fix: suggest # emit a patch only if it passes the verify-the-fix re-scan
```

Cache the AI recommendations across runs so unchanged findings are not re-queried
(`advice-cache` under the workspace + `actions/cache`):

```yaml
- uses: actions/cache@v4
  with:
    path: .quorum
    key: quorum-advice-${{ inputs.advice-model }}-${{ hashFiles('**/*.tf') }}
- uses: Martinez1991/quorum-sec-scan@v0
  with:
    target: .
    advice: "true"
    advice-provider: local
    advice-cache: .quorum/advice.json # keyed by fingerprint+provider+model
```

> **Note.** Phase 1 pulls a multi-GB model and runs CPU inference — slow on
> GitHub-hosted runners; it is best on **self-hosted/GPU runners** or locally. If
> the endpoint is unreachable the run **degrades gracefully**: the report ships
> without AI advice (Phase 0/2 still attached) and the scan does not fail.
> `--offline` does not disable the *local* provider (it is on-host).

**Phase 3 — remote provider (external API, sends findings off-host).** Opt-in and
privacy-gated: it posts finding titles/paths/controls (never source) to an
external OpenAI-compatible API, so it requires explicit consent
(`advice-allow-egress: "true"`) and an API key, is refused under `offline: true`,
and does not support `fix`:

```yaml
- uses: Martinez1991/quorum-sec-scan@v0
  with:
    target: .
    type: repo
    fail-on: high
    advice: "true"
    advice-provider: remote
    advice-allow-egress: "true" # consent: findings leave the host
    advice-endpoint: https://api.openai.com/v1
    advice-model: gpt-4o-mini
    advice-api-key: ${{ secrets.OPENAI_API_KEY }} # → QUORUM_ADVICE_API_KEY, never logged
```

Ready-to-copy pipelines in [examples/ci/](examples/ci/):

- [GitHub Actions — action](examples/ci/github-action.yml) — `uses:` the bundled action + upload SARIF.
- [GitHub Actions — container](examples/ci/github-actions.yml) — run the image directly via `container:`.
- [GitLab CI](examples/ci/gitlab-ci.yml) — SARIF/JSON artifacts + gate on exit code.

---

## Roadmap

| Phase | Delivery |
|-------|----------|
| MVP   | Trivy + Grype (SCA), consensus by `vulnId+purl`, SARIF+JSON, `:full` image |
| v0.2  | Checkov + KICS (IaC), crosswalk top-50 S3/IAM, category fallback |
| v0.3  | Kubescape + Polaris (K8s), Dockle, XML |
| v1.0  | OPA/Conftest policy-as-code layer, persistent alias cache, image profiles |
| future| separate runtime module (Falco/Tetragon stream model) |

### Scanner evaluation

Candidate engines evaluated against Quorum's model (batch scan → normalized
findings → consensus):

| Engine | Verdict |
|--------|---------|
| Polaris, kube-score | ✅ **Added** (K8s posture) — enables multi-engine k8s alongside Kubescape |
| Terrascan, tfsec | ✅ **Added** (IaC MISCONFIG) — reinforce trivy/checkov/kics; tfsec emits AVD ids (correlates with Trivy) and is deprecated upstream |
| Conftest, Regula | ✅ **Added** — Regula ships OPA-based IaC rules; Conftest runs your Rego policies (`./policy`) |
| Docker Scout | Deferred (image VULN) — Docker plugin + login for full features |
| Clair | Deferred (image VULN) — client/server architecture is heavy to bundle |
| OpenSCAP | Deferred (host/image compliance) — niche but batch-capable |
| **Syft** | **N/A** — an SBOM generator, not a finding producer (already bundled to feed grype) |
| **OPA** | **N/A** — a policy engine, not a scanner; its scanner form is Conftest |
| **Falco, Tetragon, Inspektor Gadget** | **Out of scope** — runtime/eBPF streaming, not batch scanning; belong to the future runtime module |

---

## Development

```bash
make test     # unit + adapter contract tests (fixtures in internal/adapter/testdata)
make vet
make build
make docker-full
```

Each adapter ships a contract test against a versioned fixture of the tool's
real output, so a format change breaks a test before it breaks production.

---

## Known limitations

- **MISCONFIG correlation granularity.** Scanners disagree on file paths and
  resource identity (Trivy/Checkov use the Terraform address `aws_s3_bucket.data`
  while KICS often uses the literal resource name). To make cross-engine
  consensus work, MISCONFIG findings correlate on `basename(file) + resourceType
  + canonicalControl`. Trade-off: two distinct resources of the *same type* with
  the *same* control in the *same* file may over-merge. Proper per-resource
  identity is tracked for a future release.
- **Crosswalk coverage.** `crosswalk/aws.yaml` covers common S3/IAM controls
  (derived from real scanner output); controls without a mapping stay isolated
  and flagged `unmapped` rather than guessed.

## Security of the chain itself

Bundled scanner binaries are part of your trust boundary. The `:full` image
pins each tool by version; for production, convert those to immutable
`@sha256:<digest>` references and verify release checksums (`DESIGN §12`).

## License

[Apache-2.0](LICENSE).
