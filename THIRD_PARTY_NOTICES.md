# Third-party notices

Quorum itself is licensed under **Apache-2.0** (see [LICENSE](LICENSE)).

The **`:full`** Docker image bundles the following third-party scanner binaries.
Each is redistributed under its own license; all are **Apache-2.0** at the
versions pinned in [`Dockerfile.full`](Dockerfile.full):

| Component | Project | License | Role |
|-----------|---------|---------|------|
| trivy | aquasecurity/trivy | Apache-2.0 | VULN / MISCONFIG / SECRET |
| grype | anchore/grype | Apache-2.0 | VULN |
| syft | anchore/syft | Apache-2.0 | SBOM (used by grype) |
| checkov | bridgecrewio/checkov | Apache-2.0 | MISCONFIG (IaC) |
| kics | Checkmarx/kics | Apache-2.0 | MISCONFIG (IaC) |
| terrascan | tenable/terrascan | Apache-2.0 | MISCONFIG (IaC) |
| tfsec | aquasecurity/tfsec | Apache-2.0 | MISCONFIG (IaC, Terraform; emits AVD ids → auto-correlates with Trivy) |
| regula | fugue/regula | Apache-2.0 | MISCONFIG (IaC, OPA-based) |
| dockle | goodwithtech/dockle | Apache-2.0 | image hardening (CIS-DI) |
| kubescape | kubescape/kubescape | Apache-2.0 | k8s posture (K8S_POSTURE) |
| polaris | FairwindsOps/polaris | Apache-2.0 | k8s posture (K8S_POSTURE) |
| kube-score | zegl/kube-score | Apache-2.0 | k8s posture (K8S_POSTURE) |
| conftest | open-policy-agent/conftest | Apache-2.0 | policy-as-code (runs your Rego from `./policy`) |

The image also includes base OS packages from **Alpine Linux** and, for Checkov,
a **Python** runtime plus Checkov's own dependency tree (various OSI licenses).

> **Authoritative bill of materials.** Every release publishes a machine-readable
> **SPDX SBOM** — attested for the image (`actions/attest-sbom`; verify with
> `gh attestation verify`) and shipped per-binary (`*.sbom.json` on the GitHub
> Release). Use the SBOM for the exact, complete component + license list; this
> table is a human summary of the top-level scanners only.

The `:slim` image contains only the Quorum binary (Apache-2.0) on Alpine — no
bundled scanners.

## Advisory knowledge pack (`knowledge/`, opt-in via `--advice`)

The optional advisory layer attaches curated remediation templates and links to
**OWASP** documentation (Top 10, Cheat Sheet Series). The referenced OWASP
material is authored by the **OWASP Foundation** and licensed
**CC BY-SA 4.0** (https://creativecommons.org/licenses/by-sa/4.0/).

Quorum ships only **titles and URLs** that point to the canonical OWASP pages —
no OWASP text is copied or redistributed. The short remediation snippets in
`knowledge/*.yaml` are original, illustrative examples authored for this project
(Apache-2.0, like the rest of Quorum), not derived from OWASP content.

The Phase 2 RAG corpus (`knowledge/owasp/corpus.yaml`) contains **original, brief
summarizations** describing each OWASP page, each paired with the page title and
canonical URL — provided to point readers/models at the authoritative OWASP
material, not to redistribute it. OWASP page content remains CC BY-SA 4.0 of the
OWASP Foundation. The corpus file is versioned and **digest-pinned** (a content
hash the loader verifies).
