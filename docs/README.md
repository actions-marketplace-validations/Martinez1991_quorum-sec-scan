# Quorum Documentation

Welcome to the **enterprise** documentation for **Quorum** (`quorum-sec-scan`) — a
**consensus security scanning** tool delivered as a **CLI + Docker images**. This folder describes the
product **AS-IS at version v0.8.3** (branch `main` as the source of truth). The site is bilingual —
English is the default; use the language selector in the header for the Brazilian-Portuguese version.

> 📖 **The full master index is [`00-index.md`](00-index.md)** — it holds the reading trails by
> role, the **Assumptions Register** (A-01…A-21), the **Gaps Register** (G-01…G-19), the
> **Open Questions** for stakeholders and the metadata. This `README.md` is just the shortcut that
> GitHub renders when you open the `docs/` folder.

## Scope (important)

Quorum is **CLI/Docker only**. The domains below are **N/A by architecture** and are documented as
such (with justification and, where useful, a separate "future proposal"):

| Domain | Status | Where |
|--------|--------|-------|
| Web frontend / UI | **N/A** (UX is the terminal) | [08-frontend](08-frontend.md) |
| Relational database | **N/A** (only rebuildable file caches) | [07-persistencia-e-artefatos](07-persistencia-e-artefatos.md) |
| HTTP REST API | **N/A** (the interface is the CLI + image) | [06-interfaces-cli-e-formatos](06-interfaces-cli-e-formatos.md) |
| Authentication / accounts | **N/A** | [12-seguranca](12-seguranca.md) |
| AI / LLM / ML | **N/A in the deterministic core**; opt-in advisory layer (`--advice`, off by default) | [13-ia](13-ia.md) |

## Summary

| # | Document | Description |
|---|----------|-------------|
| 00 | [Master Index](00-index.md) | Landing, trails, assumptions, gaps, questions, metadata. |
| 01 | [Overview](01-visao-geral.md) | What Quorum is, scope, principles and N/A boundaries. |
| 02 | [Functional Requirements](02-requisitos-funcionais.md) | Commands, flags, exit codes, scanners and target matrix. |
| 03 | [Non-Functional Requirements](03-requisitos-nao-funcionais.md) | Performance, SLO/SLI, supply chain, compliance. |
| 04 | [Architecture](04-arquitetura.md) | Pipeline, `internal/*` packages, fan-out and sequence diagram. |
| 05 | [Data Modeling](05-modelo-de-dados.md) | `model.Finding`, MergedFinding, fingerprints, JSON/XML. |
| 06 | [Interfaces (CLI) and Formats](06-interfaces-cli-e-formatos.md) | CLI contract, `list-scanners`, SARIF/JSON/XML. |
| 07 | [Persistence and Artifacts](07-persistencia-e-artefatos.md) | Alias cache, Grype DB, crosswalk, baseline, reports. |
| 08 | [Frontend / Terminal](08-frontend.md) | Terminal UX: stdout/stderr, summary, color/TTY. |
| 09 | [Backend](09-backend.md) | `cmd/quorum` + `internal/*` as the CLI backend. |
| 10 | [Infrastructure](10-infraestrutura.md) | Build, GHCR distribution (`:full`/`:slim`), cosign + SLSA. |
| 11 | [DevOps](11-devops.md) | CI/e2e/release workflows, PR flow, moving `v0` tag. |
| 12 | [Security](12-seguranca.md) | Threat model, risks, supply chain, frameworks. |
| 13 | [AI](13-ia.md) | No AI in the core; opt-in local/remote advisory layer (off by default). |
| 14 | [Observability](14-observabilidade.md) | `[quorum]` logs, SARIF/JSON fields, advisory metrics. |
| 15 | [Testing](15-testes.md) | Strategy, contract tests, consensus e2e, coverage, evals. |
| 16 | [Roadmap](16-roadmap.md) | V1/V2/V3 phases and SemVer release gates. |
| 17 | [Backlog](17-backlog.md) | Prioritized Epics/Stories (MoSCoW, story points). |
| 18 | [Risk Matrix](18-riscos.md) | Technical/supply-chain/operational risks. |
| 19 | [Costs](19-custos.md) | Actions/GHCR/headcount, licenses, FX. |
| 20 | [Improvements](20-melhorias.md) | Prioritized opportunities (impact × effort). |
| 21 | [Proposal — Advisory AI](21-proposta-ia.md) | The advisory-layer design (Phases 0-3, now implemented): recommendations + remediation + OWASP RAG, without touching the core. |
| 99 | [Checklists](99-checklists.md) | Adoption, QA, security, deploy and production. |

## Quick trails by role

- **First contact:** [01](01-visao-geral.md) → [06](06-interfaces-cli-e-formatos.md) → [99](99-checklists.md)
- **How it works:** [04](04-arquitetura.md) → [05](05-modelo-de-dados.md) → [09](09-backend.md)
- **Adopt in a pipeline:** [06](06-interfaces-cli-e-formatos.md) → [10](10-infraestrutura.md) → [11](11-devops.md) → [14](14-observabilidade.md)
- **Security posture:** [12](12-seguranca.md) → [18](18-riscos.md) → [13](13-ia.md)
- **Plan evolution:** [16](16-roadmap.md) → [17](17-backlog.md) → [20](20-melhorias.md)

---

Convention: files follow `NN-arquivo.md` (`00` index, `99` checklists); cross-links are relative
within `docs/`. Descriptive product documentation at v0.8.3 — for the product itself, see the
[main README](https://github.com/Martinez1991/quorum-sec-scan/blob/main/README.md).
