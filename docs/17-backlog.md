# Backlog

Backlog acionável do **Quorum** (`quorum-sec-scan`, v0.7.4) derivado do roadmap oficial
([`README.md`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/README.md) §Roadmap e [`DESIGN.md` §13](https://github.com/Martinez1991/quorum-sec-scan/blob/main/DESIGN.md)) e das lacunas
observadas no código-fonte (limitações conhecidas, itens ainda não implementados e
oportunidades de *hardening* e UX). O backlog está organizado de forma hierárquica
**Epic → Feature → User Story → Task → Subtask**, com **Critérios de Aceitação**,
**Prioridade (MoSCoW)**, **Estimativa (story points, escala Fibonacci)** e **Dependências**.

> **Revisão v0.7.4 — 2026-07-04.** Boa parte do backlog escrito na v0.2.3 **já foi entregue**
> entre v0.3 e v0.7.4: novos adapters (Polaris, kube-score, terrascan, tfsec, regula, Conftest),
> consenso de *misconfig*/K8s via crosswalk derivado de output real, observabilidade
> (`--metrics` Prometheus textfile e `--log-format json`), *hardening* de supply chain
> (pin por `@sha256`, verificação por checksum, atestação SLSA + SBOM SPDX da própria imagem),
> passthrough por scanner e *caps* de DoS. Itens entregues são marcados **✅ Entregue** e mantidos
> aqui apenas para rastreabilidade; o trabalho restante (RBAC em consenso, mais crosswalk,
> *peer* do Dockle, Syft/SBOM do alvo, UX de CLI, perfis de imagem) segue como backlog ativo.
>
> Este documento descreve trabalho **planejado/proposto**. O estado *as-is* da v0.7.4 está
> documentado em [01-visao-geral.md](01-visao-geral.md) e [10-infraestrutura.md](10-infraestrutura.md).
> Itens marcados como "proposta futura" e sem **✅** **não existem ainda** no código; são backlog.
>
> Referências de código verificadas: [`cmd/quorum/scan.go`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/cmd/quorum/scan.go),
> [`internal/cache/store.go`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/cache/store.go),
> [`internal/adapter/`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/adapter) (12 adapters), [`internal/report/`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/report),
> [`crosswalk/`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/crosswalk), [`DESIGN.md`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/DESIGN.md), [`README.md`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/README.md).

---

## 1. Convenções do backlog

### 1.1 Hierarquia

```mermaid
flowchart LR
    E[Epic] --> F[Feature]
    F --> US[User Story]
    US --> T[Task]
    T --> ST[Subtask]
    US -.-> AC[Critérios de Aceitação]
```

| Nível | Definição no Quorum | Exemplo |
|-------|---------------------|---------|
| **Epic** | Objetivo de produto que cruza vários pacotes/releases | "Cache persistente de aliases" |
| **Feature** | Capacidade entregável dentro de um Epic | "Cache com TTL e expurgo" |
| **User Story** | Necessidade de um usuário, no formato *As a … I want … so that …* | ver §4+ |
| **Task** | Unidade técnica de implementação | "Adicionar campo `expiresAt` ao registro de cache" |
| **Subtask** | Passo concreto dentro de uma Task | "Migrar schema do JSON v1→v2" |

### 1.2 Prioridade — MoSCoW

| Sigla | Significado | Critério de uso |
|-------|-------------|-----------------|
| **M** (Must) | Obrigatório para a próxima minor | Fecha lacuna do roadmap ou risco de segurança |
| **S** (Should) | Importante, mas não bloqueia release | Alto valor, com *workaround* aceitável |
| **C** (Could) | Desejável se houver folga | Melhoria incremental |
| **W** (Won't, *now*) | Fora de escopo deliberado | Itens N/A (ver §13) ou produto futuro à parte |

### 1.3 Estimativa — story points (Fibonacci)

`1, 2, 3, 5, 8, 13, 21`. **1** = mudança trivial localizada; **21** = épico inteiro que
**deve ser quebrado** antes de entrar em sprint. Pontos são esforço relativo, não horas.

### 1.4 Legenda de status (v0.7.4)

| Marca | Significado |
|-------|-------------|
| **✅ Entregue** | Já existe no código da v0.7.4 (verificado na fonte). Mantido para rastreabilidade. |
| **◑ Parcial** | Parte da feature está entregue; resta a fatia descrita. |
| **☐ Pendente** | Ainda não implementado; backlog ativo. |

### 1.5 Definição de Pronto (DoD) — aplica-se a toda User Story

- [ ] Código segue a interface canônica (adapters não calculam `correlationKey` — [`DESIGN.md` §5](https://github.com/Martinez1991/quorum-sec-scan/blob/main/DESIGN.md)).
- [ ] Testes unitários cobrindo o caminho feliz e a degradação graciosa.
- [ ] Para adapters: **teste de contrato** contra fixture versionada em [`internal/adapter/testdata`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/adapter/testdata).
- [ ] `make test`, `make vet` e `make build` verdes (cobertura verificada no CI).
- [ ] Documentação atualizada (README + doc relevante em `docs/`; site MkDocs Material no GitHub Pages).
- [ ] Princípio preservado: *false split > false merge*; *"0 findings is not proof of safety"*.
- [ ] Sem regressão de determinismo de `correlationKey`/`Fingerprint`.
- [ ] Crosswalk novo/alterado **derivado de output real** dos scanners (não inferido) — [`crosswalk/`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/crosswalk).

---

## 2. Mapa de Epics

```mermaid
flowchart TB
    subgraph done["Entregue (v0.3 → v0.7.4)"]
        E1d[E1 · Adapters ✅ 12 scanners]
        E2d[E2 · Observabilidade ✅ metrics+log json]
        E6d[E6 · Supply chain ✅ pin+SBOM+atestação]
    end
    subgraph now["Curto prazo (Must/Should)"]
        E5[E5 · Cache TTL/expurgo]
        E4[E4 · Policy gate sobre findings]
        E7[E7 · UX / CLI]
    end
    subgraph mid["Médio prazo (Should/Could)"]
        E1r[E1 · Peer do Dockle + Syft]
        E3[E3 · SBOM export + HTML + SARIF++]
        E8[E8 · Perfis de imagem / templates]
    end
    subgraph future["Futuro / N/A"]
        E9[E9 · Runtime security - produto à parte]
    end

    E1r --> E3
    E4 --> E3
    E5 --> E2d
```

| Epic | Tema | Origem | Status v0.7.4 | Prioridade restante |
|------|------|--------|---------------|---------------------|
| **E1** | Adapters (12 no total; falta *peer* do Dockle e Syft/SBOM do alvo) | Roadmap v0.3/v1.0; [`internal/adapter/`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/adapter) | ✅ Polaris, kube-score, terrascan, tfsec, regula, Conftest entregues | Should/Could |
| **E2** | Observabilidade (logs estruturados, métricas, *run summary* JSON) | Lacuna original | ◑ `--metrics` e `--log-format json` entregues; falta `run-summary.json` | Should |
| **E3** | SBOM export do alvo e relatórios (HTML, SARIF enriquecido) | Roadmap; lacuna de formatos | ☐ pendente (SBOM da *imagem* já existe na supply chain) | Should/Could |
| **E4** | Policy-as-code (Rego do usuário; gate sobre findings) | Roadmap v1.0 | ◑ Conftest roda Rego do usuário (`./policy`); falta gate sobre findings | Should |
| **E5** | Cache persistente (TTL, expurgo, cache de findings/SBOM) | Roadmap v1.0; [`internal/cache/store.go`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/cache/store.go) | ◑ `schemaVersion` + perm `0600` entregues; falta TTL/expurgo | Must |
| **E6** | Hardening/supply chain (pin por digest, SBOM da imagem, SLSA) | [`DESIGN.md` §12/§14](https://github.com/Martinez1991/quorum-sec-scan/blob/main/DESIGN.md) | ✅ pin `@sha256` + checksum + atestação SLSA/SBOM SPDX entregues | Should (resta runtime RO) |
| **E7** | UX / CLI (saída TTY, `--baseline-write`, `explain`, perfis) | Lacuna de UX | ☐ pendente | Should/Could |
| **E8** | Action / distribuição (perfis de imagem, action versionada) | Roadmap; [`action.yml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/action.yml) | ◑ action endurecida (cosign verify, socket, `v0` auto); faltam perfis | Should/Could |
| **E9** | Runtime security (Falco/Tetragon) | [`DESIGN.md` §2/§13](https://github.com/Martinez1991/quorum-sec-scan/blob/main/DESIGN.md) — **fora de escopo** | Won't (agora) | Won't |

---

## 3. Resumo priorizado (visão de portfólio)

| ID | Epic | Feature | Status | MoSCoW | SP | Dependências |
|----|------|---------|--------|--------|----|--------------|
| F-1.1 | E1 | Adapter Polaris (K8s posture) | ✅ Entregue | M | 8 | — |
| F-1.2 | E1 | Adapter Conftest/OPA (policy-as-code) | ✅ Entregue | S | 13 | F-4.1 |
| F-1.3 | E1 | Adapter Syft (SBOM do alvo) | ☐ Pendente | S | 8 | — |
| F-1.4 | E1 | Adapter Hadolint (*peer* do Dockle) | ☐ Pendente | C | 5 | — |
| F-2.1 | E2 | Logs estruturados (JSON) com nível | ✅ Entregue | S | 5 | — |
| F-2.2 | E2 | `run-summary.json` machine-readable | ☐ Pendente | S | 5 | — |
| F-2.3 | E2 | Métricas (Prometheus textfile / OTel) | ◑ Parcial | C | 8 | F-2.1 |
| F-3.1 | E3 | Export SBOM do alvo (CycloneDX/SPDX) | ☐ Pendente | S | 8 | F-1.3 |
| F-3.2 | E3 | Relatório HTML estático | ☐ Pendente | C | 8 | — |
| F-3.3 | E3 | Enriquecer SARIF (help, tags, security-severity) | ☐ Pendente | S | 3 | — |
| F-4.1 | E4 | Camada policy-as-code (Rego do usuário) | ◑ Parcial | S | 13 | — |
| F-4.2 | E4 | Política de gate declarativa (`quorum.policy.yaml`) | ☐ Pendente | C | 8 | F-4.1 |
| F-5.1 | E5 | Cache de aliases com TTL + expurgo | ◑ Parcial | M | 5 | — |
| F-5.2 | E5 | Cache de SBOM/findings por digest | ☐ Pendente | C | 13 | F-1.3 |
| F-6.1 | E6 | Pin de scanners por `@sha256` + verificação | ✅ Entregue | M | 8 | — |
| F-6.2 | E6 | SBOM e atestação da própria imagem Quorum | ✅ Entregue | S | 5 | — |
| F-6.3 | E6 | Hardening de runtime do container (rootless, RO FS) | ☐ Pendente | S | 5 | — |
| F-7.1 | E7 | Saída TTY colorida + tabela legível | ☐ Pendente | S | 5 | — |
| F-7.2 | E7 | `quorum explain <fingerprint>` | ☐ Pendente | C | 5 | F-2.2 |
| F-7.3 | E7 | Modo `--baseline-write` (gerar baseline) | ☐ Pendente | S | 3 | — |
| F-8.1 | E8 | Perfis de imagem `:sca`/`:iac`/`:k8s` | ☐ Pendente | S | 8 | F-6.1 |
| F-8.2 | E8 | Outputs ricos da Action + cache do GH | ◑ Parcial | S | 5 | — |
| F-8.3 | E8 | Templates GitLab/Azure/Jenkins ampliados | ☐ Pendente | C | 5 | — |
| F-K.1 | E1 | RBAC em consenso (segundo motor com contexto de cluster) | ☐ Pendente | C | 13 | — |
| F-X.1 | E1 | Ampliar cobertura de crosswalk (top-N controles restantes) | ☐ Pendente | S | 8 | — |

> **Entregue até v0.7.4:** F-1.1, F-1.2, F-2.1, F-6.1, F-6.2 (**~34 SP**) + parciais (F-2.3, F-4.1, F-5.1, F-8.2).
> **Restante (M+S+C):** ~110 SP. Itens **W** (E9) não pontuam — são produto separado.

---

## 4. Epic E1 — Adapters

> **Objetivo:** ampliar o *pool* de scanners mantendo a interface `Adapter`
> (`Name/Version/Supports/Capabilities/Run`) e o contrato de teste por fixture
> ([`internal/adapter/adapter.go`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/adapter/adapter.go), [`DESIGN.md` §5](https://github.com/Martinez1991/quorum-sec-scan/blob/main/DESIGN.md)).
> **Invariante:** o novo adapter emite `model.Finding` canônico e **não** calcula `correlationKey`.
>
> **Estado v0.7.4 — 12 adapters registrados** (`init()→Register` em [`internal/adapter/`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/adapter)):
> `trivy`, `grype` (VULN/SCA), `checkov`, `kics`, `terrascan`, `tfsec`, `regula`, `conftest`
> (MISCONFIG/IaC), `kubescape`, `polaris`, `kube-score` (K8S_POSTURE), `dockle` (IMG_HARDENING).
> O consenso de *misconfig*/K8s foi ativado por crosswalk derivado de output real
> ([`crosswalk/aws.yaml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/crosswalk/aws.yaml), `azure.yaml`, `gcp.yaml`, `k8s.yaml`) — princípio *false split > false merge*.

### Feature F-1.1 — Adapter Polaris (K8s posture) · ✅ **Entregue** · M · 8 SP

> **Status: ✅ Entregue.** [`internal/adapter/polaris.go`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/adapter/polaris.go) implementa `Adapter` com
> `Capabilities → model.TypeK8sPosture` (target `k8s`). O crosswalk [`crosswalk/k8s.yaml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/crosswalk/k8s.yaml)
> (hub `C-####` do kubescape) correlaciona kubescape × polaris × kube-score em controles como
> privilege-escalation, privileged, non-root, limites de CPU/mem, probes, read-only-fs,
> linux-hardening, automount-SA, network-policy, host-network, host-PID/IPC, capabilities e secrets.

#### User Story US-1.1.1 — ✅ atendida

> **Como** engenheiro de plataforma que valida manifests Kubernetes,
> **quero** que o Quorum rode o Polaris junto com o Kubescape,
> **para que** a postura de K8s tenha consenso entre motores (`detectionCount ≥ 2`).

**Critérios de Aceitação**

- [x] `quorum list-scanners` exibe `polaris` com tipo `K8S_POSTURE` e target `k8s`.
- [x] `quorum scan ./k8s --type k8s --scanners kubescape,polaris,kube-score` produz, para um manifest
      com privilégio elevado, um `MergedFinding` com `detectedBy` de múltiplos motores e `detectionCount ≥ 2`.
- [x] Severidade do Polaris é normalizada pela tabela única ([`DESIGN.md` §10](https://github.com/Martinez1991/quorum-sec-scan/blob/main/DESIGN.md)).
- [x] Crosswalk mapeia check do Polaris → `canonicalControl` (hub `C-####`; categoria como fallback).
- [x] Polaris ausente no PATH → status `unavailable` (scan não falha).
- [x] Teste de contrato contra fixture versionada em [`testdata`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/adapter/testdata).

**Nota:** Polaris também suporta target `repo` (`Supports` retorna `true` para `TargetRepo`),
mas a *capability* de consenso é `K8S_POSTURE`.

---

### Feature F-1.2 — Adapter Conftest/OPA · ✅ **Entregue** · S · 13 SP

> **Status: ✅ Entregue.** [`internal/adapter/conftest.go`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/adapter/conftest.go) avalia **o Rego do usuário**
> (por padrão em `./policy`, ou via `QUORUM_CONFTEST_ARGS="--policy <dir>"`). Sem políticas, o
> adapter reporta `error` de propósito — policy-as-code é **opt-in** e o Quorum **não embute**
> políticas opinativas ([`DESIGN.md` §2](https://github.com/Martinez1991/quorum-sec-scan/blob/main/DESIGN.md)). Violações viram `Finding` `MISCONFIG`
> (isoladas com `RuleID: "policy"`, pois regras Rego não têm id estável).

#### User Story US-1.2.1 — ✅ atendida

> **Como** time de AppSec com políticas Rego próprias,
> **quero** rodar minhas políticas OPA/Conftest pelo Quorum,
> **para que** violações de política apareçam no **mesmo** relatório de consenso.

**Critérios de Aceitação**

- [x] `--scanners conftest` roda políticas Rego sobre o alvo `repo`/`k8s`.
- [x] Violações viram `Finding` de tipo `MISCONFIG` (com `RuleID` isolado `policy`).
- [x] Usuário traz suas regras via `./policy` (ou `QUORUM_CONFTEST_ARGS`) — nenhuma política embutida.
- [x] Sem políticas configuradas → adapter `error` (comportamento esperado, opt-in), sem corromper o resto.

**Restante (fatia de F-4):** decidir se violações de política merecem um tipo próprio `POLICY`
(hoje reusa `MISCONFIG`) e habilitar o **modo B** (política sobre `[]MergedFinding` para gate) — ver F-4.

---

### Feature F-1.3 — Adapter Syft (SBOM do alvo) · ☐ **Pendente** · S · 8 SP

> **Status: ☐ Pendente.** O Syft já é usado na **supply chain** (GoReleaser/BuildKit e
> `actions/attest-sbom` geram SBOM SPDX **da própria imagem/binários** — ver F-6.2), mas **não há
> adapter** que gere SBOM **do alvo escaneado** consumível pelo pipeline (PURLs, cache, export).

#### User Story US-1.3.1

> **Como** engenheiro que precisa de inventário de dependências,
> **quero** que o Quorum gere um SBOM do alvo via Syft,
> **para que** eu tenha o componente-base reaproveitável por SCA, SBOM export e cache.

**Critérios de Aceitação**

- [ ] Syft produz inventário interno (PURLs) consumível pelo pipeline.
- [ ] Quando habilitado, alimenta o **export de SBOM** (F-3.1) e o **cache por digest** (F-5.2).
- [ ] Não emite "findings" por si — é fonte de dados, não detector (status próprio no summary).

**Dependências:** nenhuma; habilita F-3.1 e F-5.2.

---

### Feature F-1.4 — Adapter Hadolint (*peer* do Dockle) · ☐ **Pendente** · C · 5 SP

> **Status: ☐ Pendente.** Hoje `dockle` é **single-engine** para `IMG_HARDENING`
> ("no peer for consensus yet", [`README.md`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/README.md) §scanners). Um segundo motor de imagem/Dockerfile
> permite `detectionCount ≥ 2` nessa família.

#### User Story US-1.4.1

> **Como** desenvolvedor que mantém Dockerfiles,
> **quero** lint de Dockerfile via Hadolint no Quorum,
> **para que** problemas de build de imagem entrem no consenso `IMG_HARDENING`/`MISCONFIG`.

**Critérios de Aceitação**

- [ ] `hadolint` registrado; targets `repo` (detecta `Dockerfile*`).
- [ ] Regras `DL****` mapeadas para `canonicalControl` quando equivalentes a controles CIS-DI
      do Dockle (potencial `detectionCount ≥ 2` — **peer** que hoje falta).
- [ ] Entradas de crosswalk **derivadas de output real** (Hadolint × Dockle no mesmo alvo).
- [ ] Teste de contrato com fixture de saída JSON do Hadolint.

---

### Feature F-K.1 — RBAC em consenso · ☐ **Pendente** · C · 13 SP

> **Status: ☐ Pendente (limitação documentada).** RBAC segue **single-engine**: o crosswalk
> [`crosswalk/k8s.yaml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/crosswalk/k8s.yaml) deixa os controles RBAC do kubescape (C-0035/C-0185/C-0272/…)
> **sem mapeamento** de propósito, porque em manifests estáticos eles tipicamente precisam de
> **contexto de cluster vivo** e nenhum segundo motor (polaris/kube-score) dispara no mesmo objeto —
> forçar merge seria *false merge*. Preserva o princípio *false split > false merge*.

#### User Story US-K.1.1

> **Como** engenheiro de segurança de K8s,
> **quero** consenso em findings de RBAC,
> **para que** violações de RBAC ganhem `detectionCount ≥ 2` sem *false merge*.

**Critérios de Aceitação**

- [ ] Um segundo motor com contexto de cluster (ou modo *live*) dispara nos mesmos objetos RBAC.
- [ ] Overlap **verificado em output real** antes de mapear no crosswalk (não inferido).
- [ ] Até haver overlap verificado, RBAC permanece single-engine e **documentado** (sem regressão).

**Nota:** 13 SP — depende de decisão de escopo (scan estático vs. contexto de cluster).

---

### Feature F-X.1 — Ampliar cobertura de crosswalk · ☐ **Pendente** · S · 8 SP

> **Status: ☐ Pendente (dívida gerenciada).** O crosswalk já cobre um top-N sólido derivado de
> output real: **cloud** (hub AVD) — S3/IAM/EBS/SG/RDS/KMS/CloudTrail/VPC-flow-logs,
> Azure Storage/Key Vault, GCP bucket/firewall/SQL; **K8s** (hub `C-####`) — ver F-1.1;
> `tfsec` auto-correlaciona com `trivy` por emitir AVD nativo. Resta estender a cauda de controles.

**Critérios de Aceitação**

- [ ] Novos mapeamentos **derivados de output real** dos scanners (evidência de overlap).
- [ ] Cada entrada preserva *false split > false merge* (na dúvida, não mapeia).
- [ ] Cobertura incremental documentada por provedor/família.

---

## 5. Epic E2 — Observabilidade

> **Estado v0.7.4:** entregues `--metrics <arquivo>` (Prometheus textfile, `writeMetricsFile` em
> [`cmd/quorum/scan.go`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/cmd/quorum/scan.go) + [`internal/report/metrics.go`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/report/metrics.go)) e `--log-format text|json`.
> O resumo humano em `stderr` (`printSummary`) continua. **Falta** um `run-summary.json` estruturado.

### Feature F-2.1 — Logs estruturados · ✅ **Entregue** · S · 5 SP

> **Status: ✅ Entregue.** `--log-format text|json` (default `text`, retrocompatível com `[quorum] …`);
> valor inválido é rejeitado (`invalid --log-format`). `--quiet` continua suprimindo progresso.

#### User Story US-2.1.1 — ✅ atendida

> **Como** operador de CI que agrega logs em um SIEM,
> **quero** logs em JSON com nível e campos,
> **para que** eu possa filtrar e alertar sobre execuções de scan.

**Critérios de Aceitação**

- [x] Flag `--log-format text|json` (default `text`, retrocompatível).
- [x] Eventos de orquestrador (scanner start/stop/timeout/unavailable) emitidos no formato escolhido.
- [x] `--quiet` continua suprimindo logs de progresso; erros sempre visíveis.
- [x] Sem segredos nos logs (redaction: `Match` do trivy é redigido; alvo/fingerprints/contagens permitidos).

### Feature F-2.2 — `run-summary.json` machine-readable · ☐ **Pendente** · S · 5 SP

> **Status: ☐ Pendente.** Não há flag de resumo estruturado por execução; o `printSummary` humano
> continua sendo a única visão consolidada por scanner.

#### User Story US-2.2.1

> **Como** plataforma que coleta métricas de N pipelines,
> **quero** um arquivo de resumo estruturado por execução,
> **para que** dashboards consumam status por scanner e rollup de severidade sem parsear texto.

**Critérios de Aceitação**

- [ ] Flag `--summary-file run-summary.json` grava: por-scanner `{name,status,findings,duration,error}`,
      `mergedCount`, `multiDetected`, rollup por severidade e `elapsed`.
- [ ] O conteúdo espelha exatamente o `printSummary` atual (fonte única de verdade).
- [ ] Ausência da flag = comportamento atual inalterado.

**Dependências:** reusa `orchestrator.Result` ([`cmd/quorum/scan.go`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/cmd/quorum/scan.go)).

### Feature F-2.3 — Métricas · ◑ **Parcial** · C · 8 SP

> **Status: ◑ Parcial.** `--metrics <arquivo>` já grava **Prometheus textfile** (para node_exporter).
> **Falta** a variante OTLP/OpenTelemetry via env.

#### User Story US-2.3.1

> **Como** SRE,
> **quero** exportar métricas via OpenTelemetry além do textfile Prometheus,
> **para que** eu acompanhe tendência de findings entre execuções em backends OTLP.

**Critérios de Aceitação**

- [x] Flag `--metrics metrics.prom` grava métricas em formato textfile do node_exporter.
- [ ] Alternativa: endpoint OTLP via env (opt-in).
- [x] Desabilitado por padrão; nenhuma chamada de rede sem opt-in (respeita *offline-first*).

**Dependências:** F-2.1.

---

## 6. Epic E3 — SBOM export e relatórios

> **Estado v0.7.4:** três reporters — SARIF/JSON/XML ([`internal/report/`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/report)) — mais escrita de
> métricas Prometheus. **Não há** SBOM export **do alvo**, relatório HTML, nem SARIF enriquecido.
> (O SBOM **da própria imagem** já existe na supply chain — ver F-6.2.)

### Feature F-3.1 — Export SBOM do alvo (CycloneDX/SPDX) · ☐ **Pendente** · S · 8 SP

#### User Story US-3.1.1

> **Como** responsável por compliance de cadeia de suprimentos,
> **quero** exportar o SBOM do **alvo** em CycloneDX ou SPDX,
> **para que** eu cumpra requisitos regulatórios (ex.: EO 14028) com o mesmo comando de scan.

**Critérios de Aceitação**

- [ ] `--sbom cyclonedx|spdx` + `--sbom-output sbom.json` gera o SBOM do alvo.
- [ ] SBOM derivado do inventário do Syft (F-1.3); PURLs consistentes com os findings de VULN.
- [ ] Operação não bloqueante: falha de SBOM não derruba o scan principal (loga e segue).

**Dependências:** F-1.3.

### Feature F-3.2 — Relatório HTML estático · ☐ **Pendente** · C · 8 SP

#### User Story US-3.2.1

> **Como** tech lead que compartilha resultados num PR,
> **quero** um relatório HTML único (sem servidor),
> **para que** revisores vejam consenso, `confidence` e status por scanner sem ferramentas extras.

**Critérios de Aceitação**

- [ ] `--format html -o report.html` produz HTML **autônomo** (sem JS externo, sem rede).
- [ ] Mostra tabela de `MergedFinding` ordenada por `severity` e `confidence`, com `detectedBy`.
- [ ] Inclui o aviso *"0 findings is not proof of safety"* e o status por scanner.
- [ ] **N/A explícito:** não é um painel web/daemon — é artefato estático (ver [13-ia.md](13-ia.md) p/ limites de escopo).

### Feature F-3.3 — Enriquecer SARIF · ☐ **Pendente** · S · 3 SP

> **Status: ☐ Pendente.** O SARIF já preserva `partialFingerprints` ([`internal/report/sarif.go`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/report/sarif.go)),
> mas ainda **não** emite `security-severity`, `help.text` nem `tags` por regra.

#### User Story US-3.3.1

> **Como** usuário do GitHub code scanning,
> **quero** que o SARIF traga `security-severity`, `help` e `tags` por regra,
> **para que** o triage no GitHub mostre severidade e contexto corretos.

**Critérios de Aceitação**

- [ ] `rules[].properties["security-severity"]` derivado do CVSS/severidade.
- [ ] `rules[].help.text` com origem (`detectedBy`) e link do controle canônico (AVD/CIS) quando houver.
- [x] `partialFingerprints` preservado (sem regressão de dedup — [`DESIGN.md` §11](https://github.com/Martinez1991/quorum-sec-scan/blob/main/DESIGN.md)).
- [ ] Teste atualizado em [`internal/report/report_test.go`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/report/report_test.go).

---

## 7. Epic E4 — Policy-as-code

> Roadmap v1.0: "OPA/Conftest policy-as-code layer". Princípio do design: OPA/Conftest
> **não** é "scanner", é camada **opcional** em que **o usuário traz as regras**
> ([`DESIGN.md` §2](https://github.com/Martinez1991/quorum-sec-scan/blob/main/DESIGN.md)).

### Feature F-4.1 — Camada policy-as-code · ◑ **Parcial** · S · 13 SP

> **Status: ◑ Parcial.** O **modo A** (política Rego sobre o alvo IaC/K8s → violações viram `Finding`)
> já existe via `conftest` (F-1.2): carrega o Rego do usuário de `./policy`/`QUORUM_CONFTEST_ARGS`,
> **nenhuma política embutida**, e degrada com status `error` sem corromper o relatório.
> **Falta o modo B:** avaliar política sobre os próprios `[]MergedFinding` para **decidir o gate**.

#### User Story US-4.1.1

> **Como** time de governança,
> **quero** avaliar políticas Rego sobre o alvo e/ou sobre os próprios findings do Quorum,
> **para que** decisões de gate sigam nossas regras de negócio, não só severidade.

**Critérios de Aceitação**

- [x] Carrega bundles Rego do usuário (`./policy` / `QUORUM_CONFTEST_ARGS`; nenhuma política embutida).
- [x] Modo A: política sobre o alvo (IaC/K8s) → violações viram `Finding` `MISCONFIG`.
- [ ] Modo B: política sobre `[]MergedFinding` → pode **decidir o gate** (ex.: "bloquear se algum
      finding `confidence ≥ 0.8` e `severity ≥ HIGH`").
- [x] Degradação graciosa: erro de avaliação de política → status `error` do "scanner" policy,
      sem corromper o resto do relatório.

**Dependências:** habilita F-4.2. **Nota:** o modo B é a fatia restante desta feature.

### Feature F-4.2 — Política de gate declarativa · ☐ **Pendente** · C · 8 SP

#### User Story US-4.2.1

> **Como** mantenedor,
> **quero** declarar o gate em `quorum.policy.yaml` (limiares por tipo/severidade/confidence),
> **para que** o critério de bloqueio fique versionado e auditável, além do simples `--fail-on`.

**Critérios de Aceitação**

- [ ] YAML declarativo: regras como `{type: VULN, minSeverity: HIGH, minConfidence: 0.7 → fail}`.
- [ ] Convive com `--fail-on`/`--min-severity` (as flags continuam funcionando; YAML refina).
- [ ] Exit codes inalterados (`0/1/2`, [`README.md`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/README.md) §Exit codes).

---

## 8. Epic E5 — Cache persistente

> **Estado v0.7.4:** o cache JSON persistente de aliases ([`internal/cache/store.go`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/cache/store.go))
> foi endurecido: arquivo `aliases.json` com permissão `0600` e **`schemaVersion`** (versionamento de
> schema), *flush* atômico e tolerante a falha (cache corrompido → cache vazio). **Lacunas restantes:**
> sem TTL/expiração de entradas e sem cache de SBOM/findings por digest.

### Feature F-5.1 — TTL + expurgo de cache · ◑ **Parcial** · M · 5 SP

> **Status: ◑ Parcial.** `schemaVersion` e perm `0600` entregues (base para migração segura).
> **Falta** TTL/revalidação e o subcomando de expurgo.

#### User Story US-5.1.1

> **Como** usuário de CI de longa duração,
> **quero** que entradas de alias expirem e o cache não cresça indefinidamente,
> **para que** dados de alias desatualizados sejam revalidados e o arquivo permaneça pequeno.

**Critérios de Aceitação**

- [x] Registro versionado por `schemaVersion` (base para migração transparente).
- [ ] Registro carrega `fetchedAt`; `--cache-ttl 720h` revalida entradas vencidas via OSV (respeita `--offline`).
- [x] Cache corrompido/ilegível continua produzindo cache vazio (sem quebrar scan — invariante atual).
- [ ] `quorum cache prune` remove entradas vencidas.

| Task | SP | Subtasks |
|------|----|----------|
| T-5.1.1a · adicionar `fetchedAt` ao registro (schema já versionado) | 2 | struct com timestamp; migração via `schemaVersion` atual; teste |
| T-5.1.1b · lógica de TTL no `alias.Resolver` | 1 | considerar expirado antes do hit; respeitar `--offline` |
| T-5.1.1c · subcomando `cache prune` | 1 | iterar e remover vencidos; log de contagem |

### Feature F-5.2 — Cache de SBOM/findings por digest · ☐ **Pendente** · C · 13 SP

#### User Story US-5.2.1

> **Como** pipeline que re-escaneia a mesma imagem por digest,
> **quero** reaproveitar SBOM/findings em cache por `sha256` da imagem,
> **para que** re-scans sejam muito mais rápidos quando o conteúdo não mudou.

**Critérios de Aceitação**

- [ ] Chave de cache = digest do alvo (imagem) ou hash do tree (repo).
- [ ] `--no-cache`/cache miss recalculam; resultado determinístico idêntico ao scan sem cache.
- [ ] Invalidações: versão do scanner muda → invalida (a versão entra na chave).

**Dependências:** F-1.3 (Syft). **Nota:** quebrar; risco de invalidação incorreta. 13 SP.

---

## 9. Epic E6 — Hardening de supply chain

> **Estado v0.7.4 — largamente entregue.** [`Dockerfile.full`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/Dockerfile.full), [`.goreleaser.yaml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/.goreleaser.yaml)
> e [`release.yml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/.github/workflows/release.yml) foram endurecidos: bases pinadas por `@sha256`; kubescape/tfsec/terrascan/regula/conftest
> verificados por checksum; atestação **SLSA build-provenance** e **SBOM SPDX** (`actions/attest-sbom`)
> para a imagem e por-binário (GoReleaser/syft), além de `BuildKit sbom: true`; cosign keyless com
> retry; grype DB pré-cacheado com `GRYPE_DB_VALIDATE_AGE=false` (não expira); `THIRD_PARTY_NOTICES.md`.
> Além de *hardening* de execução: `--output` com `filepath.Clean` e perm `0600`; id da OSV validado e
> `url.PathEscape`; **argument injection** recusada (target começando com `-`); *caps* de DoS
> (`QUORUM_MAX_OUTPUT_BYTES` = 512 MiB; `QUORUM_MAX_TARGET_BYTES` = 20 GiB); redaction de segredos.

### Feature F-6.1 — Pin de scanners por `@sha256` + verificação · ✅ **Entregue** · M · 8 SP

> **Status: ✅ Entregue.** Bases pinadas por `@sha256`; scanners baixados verificados por checksum
> (falha o build em divergência); grype DB pré-cacheado sem expiração.

#### User Story US-6.1.1 — ✅ atendida

> **Como** consumidor da imagem `:full`,
> **quero** que cada scanner embutido seja pinado por digest e verificado por checksum no build,
> **para que** um comprometimento de tag *upstream* não entre na minha *trust boundary*.

**Critérios de Aceitação**

- [x] [`Dockerfile.full`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/Dockerfile.full) referencia bases por `@sha256:<digest>` (não tag móvel).
- [x] Build valida checksum de binários baixados (kubescape/tfsec/terrascan/regula/conftest) e falha em divergência.
- [x] Documentado em [10-infraestrutura.md](10-infraestrutura.md) e na seção de supply chain do README.
- [x] CI [`release.yml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/.github/workflows/release.yml) assina keyless (cosign, com retry) e gera atestação SLSA build-provenance.

### Feature F-6.2 — SBOM e atestação da própria imagem Quorum · ✅ **Entregue** · S · 5 SP

> **Status: ✅ Entregue.** `actions/attest-sbom` gera **SBOM SPDX atestado** para a imagem e por-binário
> (GoReleaser/syft), além de `BuildKit sbom: true`; atestação **SLSA build-provenance** verificável via
> `gh attestation verify`; assinatura keyless verificável via `cosign verify`. A GitHub Action
> ([`action.yml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/action.yml) composite) **cosign-verifica** a imagem antes de rodar.

#### User Story US-6.2.1 — ✅ atendida

> **Como** auditor da minha cadeia de suprimentos,
> **quero** que as imagens `:full`/`:slim` publiquem um SBOM próprio e atestação,
> **para que** eu inventarie o que está dentro do Quorum, não só do que ele escaneia.

**Critérios de Aceitação**

- [x] `release.yml` gera SBOM SPDX atestado da imagem/binários e o anexa (GHCR/atestação).
- [x] Atestação SLSA build-provenance verificável via `gh attestation verify`.
- [x] `cosign verify` da assinatura keyless documentado e exercido no fluxo de release e na Action.

### Feature F-6.3 — Hardening de runtime do container · ☐ **Pendente** · S · 5 SP

> **Status: ☐ Pendente.** A *supply chain* está endurecida, mas rodar o container como não-root com
> FS read-only por padrão ainda é backlog.

#### User Story US-6.3.1

> **Como** operador de segurança,
> **quero** que o container Quorum rode como não-root e com FS read-only,
> **para que** o blast radius de uma falha do orquestrador seja mínimo.

**Critérios de Aceitação**

- [ ] Imagens rodam como UID não-root por padrão (montagem `/work` permanece gravável quando preciso).
- [ ] Compatível com `--read-only` + `--cap-drop ALL` documentado nos exemplos.
- [ ] Exemplo de SecurityContext para uso como `container:` em GitHub Actions.
- [ ] Cache (`~/.cache/quorum`) redirecionável via env quando o HOME não for gravável.

---

## 10. Epic E7 — UX / CLI

> **Estado v0.7.4:** comandos `scan` e `list-scanners`; saída humana no `stderr summary`
> (`printSummary`); baseline **de leitura** via `--baseline` (default `.quorumignore`,
> [`cmd/quorum/scan.go`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/cmd/quorum/scan.go)). **Falta** UX de terminal (tabela colorida),
> geração de baseline e `explain`.

### Feature F-7.1 — Saída TTY legível · ☐ **Pendente** · S · 5 SP

#### User Story US-7.1.1

> **Como** desenvolvedor rodando o Quorum localmente,
> **quero** uma tabela colorida de findings no terminal,
> **para que** eu entenda o resultado sem abrir o SARIF.

**Critérios de Aceitação**

- [ ] Quando `stdout` é um TTY e `--format` não foi forçado, exibir tabela legível
      (severidade colorida, `detectionCount`, `confidence`).
- [ ] Cores desligadas se `NO_COLOR` setado ou saída não-TTY (CI permanece estável).
- [ ] `--quiet` suprime; formatos de máquina (sarif/json/xml) inalterados quando explicitados.

### Feature F-7.2 — `quorum explain <fingerprint>` · ☐ **Pendente** · C · 5 SP

#### User Story US-7.2.1

> **Como** analista triando um finding,
> **quero** `quorum explain <fingerprint>` a partir de um relatório,
> **para que** eu veja por que o `confidence` tem aquele valor (pesos de diversidade/severidade/autoridade).

**Critérios de Aceitação**

- [ ] Recebe um relatório JSON (`--from report.json`) + fingerprint.
- [ ] Mostra membros, `detectedBy`, e a **decomposição** da fórmula de confiança ([`DESIGN.md` §9](https://github.com/Martinez1991/quorum-sec-scan/blob/main/DESIGN.md)).
- [ ] Mensagem clara se o fingerprint não existir.

**Dependências:** F-2.2 (resumo/relatório machine-readable estável).

### Feature F-7.3 — `--baseline-write` (gerar baseline) · ☐ **Pendente** · S · 3 SP

> **Status: ☐ Pendente.** Hoje `--baseline` só **lê** um arquivo existente (`filter.LoadBaseline`);
> não há geração automática.

#### User Story US-7.3.1

> **Como** equipe adotando `--fail-on` pela primeira vez num repo com findings legados,
> **quero** gerar um `.quorumignore` a partir do scan atual,
> **para que** eu congele o backlog existente e barre apenas regressões novas.

**Critérios de Aceitação**

- [ ] `quorum scan … --baseline-write .quorumignore` grava 1 fingerprint por linha com comentário
      (`# <title> [<severity>] reviewed <data>`).
- [ ] Formato 100% compatível com o leitor de baseline atual (`filter.LoadBaseline`).
- [ ] Não escreve nada se o scan falhar com erro de runtime (exit 2).

**Exemplo de saída**

```
# .quorumignore — gerado por quorum --baseline-write em 2026-07-04
2f1a…e9c4   # CVE-2021-… in apk-tools [HIGH] reviewed 2026-07-04
MISCONFIG|main.tf|aws_s3_bucket|AVD-AWS-0089   # S3 logging [MEDIUM] reviewed 2026-07-04
```

---

## 11. Epic E8 — Action / distribuição

> **Estado v0.7.4:** a Action composite ([`action.yml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/action.yml)) **cosign-verifica** a imagem, monta
> automaticamente `/var/run/docker.sock` em `type: image` (evita falso-zero em scan de imagem local)
> e expõe inputs `scanner-args` e `docker-socket`. A tag móvel `v0` é **avançada automaticamente**
> por [`tag-major.yml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/.github/workflows) a cada release semver. Imagens `:full` (linux/amd64) e `:slim`
> (amd64+arm64) no GHCR; GoReleaser para binários; exemplos em [`examples/ci/`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/examples/ci).
> **Falta** perfis de imagem enxutos e outputs numéricos ricos.

### Feature F-8.1 — Perfis de imagem `:sca`/`:iac`/`:k8s` · ☐ **Pendente** · S · 8 SP

#### User Story US-8.1.1

> **Como** pipeline que só faz SCA,
> **quero** uma imagem enxuta com apenas Trivy+Grype,
> **para que** o pull e a superfície de ataque sejam menores que a `:full`.

**Critérios de Aceitação**

- [ ] Tags `:sca` (trivy+grype), `:iac` (checkov+kics+terrascan+tfsec+regula+conftest) e
      `:k8s` (kubescape+polaris+kube-score) publicadas.
- [ ] Cada perfil herda o pin por digest (F-6.1) e a assinatura/atestação (F-6.2).
- [ ] README documenta a matriz de tags atualizada (hoje `:full`/`:slim`).

**Dependências:** F-6.1 (já entregue).

### Feature F-8.2 — Outputs ricos da Action + cache do GH · ◑ **Parcial** · S · 5 SP

> **Status: ◑ Parcial.** A Action já foi endurecida (cosign verify, docker-socket automático,
> `scanner-args`, tag `v0` móvel automática). **Falta** expor outputs numéricos e exemplo de cache.

#### User Story US-8.2.1

> **Como** autor de workflow,
> **quero** outputs estruturados da Action e cache do alias-store entre runs,
> **para que** eu reaja ao resultado e acelere execuções.

**Critérios de Aceitação**

- [ ] Outputs além de `output-file`/`exit-code`: `critical-count`, `high-count`, `multi-detected-count`.
- [ ] Exemplo usando `actions/cache` para `~/.cache/quorum` (integra com F-5.1).
- [x] Tag móvel `v0` funciona (avançada automaticamente por `tag-major.yml`); pin por `@<sha>` documentado.

### Feature F-8.3 — Templates GitLab/Azure/Jenkins · ☐ **Pendente** · C · 5 SP

#### User Story US-8.3.1

> **Como** usuário fora do GitHub,
> **quero** exemplos prontos para GitLab CI, Azure Pipelines e Jenkins,
> **para que** eu adote o Quorum no meu CI sem reescrever do zero.

**Critérios de Aceitação**

- [ ] Novos arquivos em [`examples/ci/`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/examples/ci) para Azure e Jenkins (GitLab já existe).
- [ ] Cada exemplo mostra gating por exit code, upload de artefato SARIF/JSON e `cosign verify`.

---

## 12. Epic E9 — Runtime security (produto à parte) · **Won't (agora)**

> [`DESIGN.md` §2/§13](https://github.com/Martinez1991/quorum-sec-scan/blob/main/DESIGN.md): runtime (Falco/Tetragon/Inspektor Gadget) segue **modelo de
> *stream***, que **não cabe** num scan estático. Mantido como **proposta futura, produto separado**.

| Item | MoSCoW | Justificativa |
|------|--------|---------------|
| Módulo de runtime (stream Falco/Tetragon) | **W** | Modelo arquitetural incompatível com o orquestrador *stateless* atual |
| OpenSCAP host scanning | **W** | Alvo (host vivo) fora do escopo CLI/Docker de scan de artefato |

> Itens deste epic permanecem no backlog apenas como sinalização de **não-escopo**. Reabrir só com
> decisão de produto formal — seriam um repositório/produto distinto.

---

## 13. Itens N/A do template enterprise

Templates corporativos de backlog costumam exigir épicos que **não se aplicam** ao Quorum
por decisão de arquitetura (CLI/Docker only, *stateless*). Declaração explícita (inalterada na v0.7.4):

| Item de template | Status | Justificativa técnica | Proposta futura (separada) |
|------------------|--------|-----------------------|----------------------------|
| Frontend web / painel | **N/A** | Não há UI/daemon; saída é relatório estático e exit code | F-3.2 (HTML estático, **não** é painel) |
| Banco de dados relacional | **N/A** | Estado mínimo é cache JSON local ([`internal/cache/store.go`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/cache/store.go)); sem persistência relacional | — |
| API REST HTTP / autenticação / contas | **N/A** | Ferramenta de linha de comando; sem servidor, sem multiusuário | — |
| IA / LLM | **N/A** | `confidence` é fórmula determinística, não modelo; ver [13-ia.md](13-ia.md) | — |
| Cloud/K8s de **runtime** | **N/A** | Quorum escaneia **manifests** (`--type k8s`), não clusters vivos | E9 (runtime, produto à parte) |

---

## 14. Rastreabilidade roadmap → backlog

```mermaid
flowchart LR
    R03["Roadmap v0.3<br/>Kubescape+Polaris, Dockle, XML"] --> F11["F-1.1 Polaris ✅"]
    R10["Roadmap v1.0<br/>OPA/Conftest, alias cache persistente, perfis de imagem"]
    R10 --> F41["F-4.1 Policy-as-code ◑"]
    R10 --> F12["F-1.2 Conftest ✅"]
    R10 --> F51["F-5.1 Cache TTL ◑"]
    R10 --> F81["F-8.1 Perfis de imagem ☐"]
    RS["Roadmap: Syft p/ SBOM"] --> F13["F-1.3 Syft ☐"]
    RS --> F31["F-3.1 SBOM export ☐"]
    D12["DESIGN §12/§14<br/>pin por digest, supply chain"] --> F61["F-6.1 Pin digest ✅"]
    D12 --> F62["F-6.2 SBOM+atestação ✅"]
    OBS["Lacuna observabilidade"] --> F21["F-2.1 log json ✅"]
    OBS --> F23["F-2.3 metrics ◑"]
    RBAC["k8s.yaml: RBAC single-engine"] --> FK1["F-K.1 RBAC consenso ☐"]
    RF["Roadmap futuro<br/>runtime"] --> E9w["E9 · Won't"]
```

| Origem (roadmap/doc) | Backlog | Status |
|----------------------|---------|--------|
| v0.3 — Polaris | F-1.1 | ✅ entregue |
| v0.3 — XML / Dockle | — | ✅ entregue (v0.2.x) |
| v0.3+ — kube-score, terrascan, tfsec, regula, Conftest | E1 (adapters) | ✅ entregue |
| v1.0 — OPA/Conftest policy-as-code | F-1.2 (modo A ✅), F-4.1 (modo B ☐), F-4.2 | ◑ parcial |
| v1.0 — alias cache persistente | base + `schemaVersion`/`0600` ✅; F-5.1 (TTL/expurgo), F-5.2 | ◑ parcial |
| v1.0 — perfis de imagem | F-8.1 | ☐ pendente |
| Syft p/ SBOM | F-1.3, F-3.1 (do alvo) | ☐ pendente (imagem já tem SBOM) |
| DESIGN §12/§14 — pin por digest, supply chain | F-6.1, F-6.2 ✅; F-6.3 ☐ | ◑ parcial |
| Observabilidade (metrics/log) | F-2.1 ✅, F-2.3 ◑, F-2.2 ☐ | ◑ parcial |
| Caps de DoS + hardening de execução | `QUORUM_MAX_OUTPUT_BYTES`/`QUORUM_MAX_TARGET_BYTES`, argument-injection, redaction | ✅ entregue |
| Action endurecida (cosign, socket, `v0` auto) | F-8.2 (parcial) | ◑ parcial |
| `crosswalk/k8s.yaml` — RBAC single-engine | F-K.1 | ☐ pendente (documentado) |
| Limitação "0 findings is not proof of safety" | F-2.2, F-3.2 (avisos), F-7.1 | ☐ pendente |
| Limitação granularidade MISCONFIG ([`README.md`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/README.md) §Known limitations) | candidato a Epic futuro "identidade por recurso" (a refinar) | ☐ |
| futuro — runtime | E9 (Won't) | Won't |

---

## 15. Próximos passos sugeridos (primeira sprint candidata)

Com os *Musts* de supply chain (F-6.1/F-6.2) e adapters (F-1.1/F-1.2) já **entregues**, a próxima
janela foca em fechar as fatias parciais de maior desbloqueio, ~26 SP:

- [ ] **F-5.1** Cache TTL + expurgo (5 SP) — `fetchedAt` + `cache prune` sobre o schema já versionado.
- [ ] **F-2.2** `run-summary.json` (5 SP) — desbloqueia dashboards e `explain`.
- [ ] **F-4.1 (modo B)** Gate por política sobre findings (8 SP) — completa a camada policy-as-code.
- [ ] **F-1.4** Adapter Hadolint (5 SP) — dá *peer* ao Dockle para consenso `IMG_HARDENING`.
- [ ] **F-3.3** Enriquecer SARIF (3 SP) — melhora triage no GitHub sem regressão de dedup.

---

## Premissas

- **Versão de referência.** Backlog alinhado à **v0.7.4** (revisão 2026-07-04); os estados *as-is*
  (o que já existe vs. lacuna) foram conferidos no código lido: [`cmd/quorum/scan.go`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/cmd/quorum/scan.go),
  [`internal/adapter/`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/adapter) (12 adapters registrados via `init()→Register`),
  [`internal/cache/store.go`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/cache/store.go), [`internal/report/`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/report), [`crosswalk/`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/crosswalk),
  além de [`DESIGN.md`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/DESIGN.md) e [`README.md`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/README.md).
- **Itens já entregues permanecem para rastreabilidade.** Adapters (Polaris, kube-score, terrascan,
  tfsec, regula, Conftest), consenso via crosswalk, observabilidade (`--metrics`/`--log-format json`),
  supply chain (pin `@sha256`, checksum, atestação SLSA/SBOM SPDX) e *caps* de DoS já existem no código
  (v0.3→v0.7.4); aparecem marcados **✅** e o backlog cobre apenas suas **evoluções** restantes.
- **Estimativas são relativas.** Story points em Fibonacci refletem esforço/risco relativo de uma
  equipe que conhece o codebase, não horas. Itens de 13/21 SP **devem ser quebrados** antes do sprint.
- **MoSCoW é por momento.** A classificação reflete a próxima janela de releases; "Won't" significa
  "não agora", não "nunca" (especialmente E9, condicionado a decisão de produto).
- **Escopo CLI/Docker preservado.** Nenhum item propõe frontend web, banco relacional, API REST HTTP,
  autenticação/contas ou IA/LLM; esses constam como **N/A** (§13) por decisão de arquitetura.
- **Determinismo é invariante.** Qualquer feature deve preservar `correlationKey`/`Fingerprint`
  determinísticos e o princípio *false split > false merge*; mudanças que alterem a entrada
  (ex.: nova versão de scanner) podem alterar a saída legitimamente.
- **Flags/comandos já entregues vs. propostos.** Já existem no CLI: `--metrics`, `--log-format`,
  `--baseline` (leitura), `--min-severity`, `--fail-on`, `--crosswalk`, `--cache`, `--offline`, além do
  passthrough por env `QUORUM_<SCANNER>_ARGS` (ex.: `QUORUM_CHECKOV_ARGS` com `bc-api-key` destrava
  políticas Prisma) e dos *caps* `QUORUM_MAX_OUTPUT_BYTES`/`QUORUM_MAX_TARGET_BYTES`. **Ainda não existem**
  (são propostas deste backlog, a confirmar no refinamento): `--summary-file`, `--sbom`/`--sbom-output`,
  `--baseline-write`, `--cache-ttl`, `quorum.policy.yaml` e os subcomandos `explain`/`cache prune`.
- **Crosswalk como dívida gerenciada — porém já ativo.** O consenso de *misconfig*/K8s está ligado com
  crosswalk **derivado de output real** (`false split > false merge`): cloud (hub AVD),
  K8s (hub `C-####`), `tfsec`↔`trivy` via AVD nativo. Novos mapeamentos presumem manutenção incremental
  (top-N controles) e **evidência de overlap** antes de mapear, conforme [`DESIGN.md` §6/§14](https://github.com/Martinez1991/quorum-sec-scan/blob/main/DESIGN.md).
- **RBAC segue single-engine por decisão de qualidade.** Os controles RBAC do kubescape ficam sem
  mapeamento no [`crosswalk/k8s.yaml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/crosswalk/k8s.yaml) porque exigem contexto de cluster vivo e nenhum segundo motor
  dispara no mesmo objeto estático; consenso de RBAC (F-K.1) só entra com overlap verificado.
