# Requisitos Funcionais

Este documento especifica os **Requisitos Funcionais (RF)** do Quorum (`quorum-sec-scan`), versão **v0.7.4** (revisão de **2026-07-04**). O Quorum é uma ferramenta **CLI/Docker** de _consensus security scanning_: orquestra um pool de **12 scanners** open-source (trivy, grype, checkov, kics, dockle, kubescape, polaris, kube-score, terrascan, tfsec, regula, conftest), normaliza todos os achados para um modelo canônico (`model.Finding`), resolve aliases de vulnerabilidade, correlaciona achados equivalentes por uma chave determinística (`correlationKey`), pontua a confiança do consenso (`confidence`) e emite um relatório unificado (SARIF/JSON/XML), com _gating_ por exit code para CI/CD.

Cada RF abaixo é derivado **diretamente do código-fonte** (`cmd/quorum/*.go` e `internal/*`) e descrito com ID, Nome, Descrição, Fluxo, Entradas, Saídas, Regras de negócio, Prioridade e Dependências. Os RFs cobrem a superfície real do produto **as-is**; capacidades que não existem (frontend web, banco relacional, API REST, IA/LLM, autenticação) estão marcadas como **N/A** na seção [Itens fora de escopo (N/A)](#itens-fora-de-escopo-na).

> Princípio de projeto que permeia todos os RFs: **"false split > false merge"** e **"0 findings is not proof of safety"**. O sistema prefere isolar um achado a fundi-lo incorretamente, e nunca trata "0 vulnerabilidades" como prova de segurança — o status por scanner é sempre reportado.
>
> **O que mudou desde a v0.2.3** (as-is v0.7.4): o pool cresceu de 6 para **12 scanners**; o **consenso passou a ser ativo também para MISCONFIG/K8S_POSTURE/IaC** (não só SCA), via crosswalk derivado de output real (`crosswalk/{aws,azure,gcp,k8s}.yaml`); novas flags `--metrics` e `--log-format`; _passthrough_ de argumentos por scanner via `QUORUM_<SCANNER>_ARGS`; _caps_ de DoS para saída de scanner e tamanho de target; validação do `target` contra _argument injection_; e endurecimento de I/O (relatório com `0600` + `filepath.Clean`).

---

## Índice de Requisitos

| ID | Nome | Prioridade | Componente principal |
|----|------|-----------|----------------------|
| [RF-001](#rf-001--comando-scan-de-um-target) | Comando `scan` de um target | Obrigatório | `cmd/quorum/scan.go` |
| [RF-002](#rf-002--inferência-e-seleção-do-tipo-de-target) | Inferência e seleção do tipo de target | Obrigatório | `cmd/quorum/scan.go` |
| [RF-003](#rf-003--listar-scanners-registrados-list-scanners) | Listar scanners registrados (`list-scanners`) | Obrigatório | `cmd/quorum/root.go` |
| [RF-004](#rf-004--seleção-de-scanners) | Seleção de scanners | Obrigatório | `orchestrator`, `adapter` |
| [RF-005](#rf-005--execução-paralela-fan-out-com-timeout-por-scanner) | Execução paralela (fan-out) com timeout por scanner | Obrigatório | `orchestrator` |
| [RF-006](#rf-006--probe-de-versão-e-disponibilidade-do-scanner) | Probe de versão e disponibilidade do scanner | Obrigatório | `orchestrator`, `adapter` |
| [RF-007](#rf-007--status-por-scanner-transparência-de-execução) | Status por scanner (transparência de execução) | Obrigatório | `orchestrator`, `report` |
| [RF-008](#rf-008--normalização-canônica-de-achados) | Normalização canônica de achados | Obrigatório | `adapter`, `model`, `severity` |
| [RF-009](#rf-009--resolução-de-aliases-de-vulnerabilidade) | Resolução de aliases de vulnerabilidade | Obrigatório | `alias`, `cache` |
| [RF-010](#rf-010--modo-offline-osv-desligado) | Modo offline (OSV desligado) | Obrigatório | `cmd/quorum/scan.go`, `alias` |
| [RF-011](#rf-011--cache-de-aliases) | Cache de aliases | Recomendado | `cache` |
| [RF-012](#rf-012--crosswalk-rule--controle-canônico) | Crosswalk rule → controle canônico | Obrigatório | `crosswalk`, `correlate` |
| [RF-013](#rf-013--fallback-automático-do-crosswalk-bundled) | Fallback automático do crosswalk bundled | Recomendado | `cmd/quorum/scan.go` |
| [RF-014](#rf-014--correlação-por-correlationkey-e-fingerprint) | Correlação por `correlationKey` e fingerprint | Obrigatório | `correlate` |
| [RF-015](#rf-015--scoring-de-consenso-e-agregação) | Scoring de consenso e agregação | Obrigatório | `consensus` |
| [RF-016](#rf-016--emissão-de-relatório-sarifjsonxml) | Emissão de relatório SARIF/JSON/XML | Obrigatório | `report` |
| [RF-017](#rf-017--baseline-de-supressão-quorumignore) | Baseline de supressão (`.quorumignore`) | Obrigatório | `filter` |
| [RF-018](#rf-018--filtro-de-severidade-mínima---min-severity) | Filtro de severidade mínima (`--min-severity`) | Obrigatório | `filter`, `severity` |
| [RF-019](#rf-019--gate-de-falha---fail-on-e-exit-codes) | Gate de falha (`--fail-on`) e exit codes | Obrigatório | `cmd/quorum/scan.go`, `severity` |
| [RF-020](#rf-020--saída-em-arquivo-ou-stdout) | Saída em arquivo ou stdout | Obrigatório | `cmd/quorum/scan.go` |
| [RF-021](#rf-021--resumo-de-console-e-logs-de-progresso) | Resumo de console e logs de progresso | Recomendado | `cmd/quorum/scan.go` |
| [RF-022](#rf-022--versão-da-ferramenta) | Versão da ferramenta | Recomendado | `cmd/quorum/root.go` |
| [RF-023](#rf-023--exportação-de-métricas-prometheus---metrics) | Exportação de métricas Prometheus (`--metrics`) | Recomendado | `cmd/quorum/scan.go`, `report` |
| [RF-024](#rf-024--formato-do-log-de-progresso---log-format) | Formato do log de progresso (`--log-format`) | Recomendado | `cmd/quorum/scan.go` |
| [RF-025](#rf-025--passthrough-de-argumentos-por-scanner-quorum__args) | Passthrough de argumentos por scanner (`QUORUM_<SCANNER>_ARGS`) | Recomendado | `internal/adapter` |
| [RF-026](#rf-026--caps-de-dos-tamanho-de-saída-e-de-target) | Caps de DoS: tamanho de saída e de target | Obrigatório | `internal/adapter`, `cmd/quorum/scan.go` |
| [RF-027](#rf-027--validação-do-target-argument-injection) | Validação do target (argument injection) | Obrigatório | `cmd/quorum/scan.go` |

---

## Visão geral do pipeline

O pipeline executado pelo comando `scan` é linear e determinístico após a fase de fan-out:

```mermaid
flowchart TD
    A["scan target (flags)"] --> A0["RF-027: validar target ref<br/>(recusa prefixo '-')"]
    A0 --> B["RF-002: resolver tipo de target<br/>image | repo | k8s"]
    B --> B0["RF-026: cap de tamanho do target<br/>(QUORUM_MAX_TARGET_BYTES)"]
    B0 --> C["RF-004: selecionar adapters<br/>(todos ou --scanners)"]
    C --> D["RF-005: fan-out paralelo<br/>(goroutines + timeout)"]
    D --> E["RF-006: probe de versão<br/>(60s, distingue OOM/timeout/ausente)"]
    E --> F["RF-008/RF-025/RF-026: normalizar<br/>output → model.Finding (extraArgs, cap de saída)"]
    F --> G["RF-009/RF-012: enrich<br/>(aliases VULN + crosswalk MISCONFIG/K8S/IaC)"]
    G --> H["RF-014: correlationKey + fingerprint"]
    H --> I["RF-015: consenso<br/>(merge + confidence + severidade agregada)"]
    I --> J["RF-017/RF-018: filtros<br/>(baseline + min-severity)"]
    J --> K["RF-016/RF-020: relatório<br/>SARIF | JSON | XML → arquivo/stdout"]
    K --> L["RF-007/RF-021/RF-024: status por scanner + resumo (text/json)"]
    L --> L2["RF-023: métricas Prometheus (--metrics)"]
    L2 --> M["RF-019: gate fail-on → exit code"]
```

Referência de pacotes: `cmd/quorum` (CLI cobra) → `internal/orchestrator` → `internal/adapter` (12 scanners) → `internal/{alias,cache,crosswalk}` (enrich) → `internal/correlate` → `internal/consensus` → `internal/filter` → `internal/report`.

---

## RF-001 — Comando `scan` de um target

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-001 |
| **Nome** | Comando `scan` de um target |
| **Descrição** | O usuário deve poder escanear um único target (imagem de container, repositório/diretório IaC ou manifests k8s) executando o pool de scanners e produzindo um relatório de consenso. É o comando central da ferramenta. |
| **Prioridade** | Obrigatório |

**Fluxo**

```mermaid
sequenceDiagram
    actor U as Usuário/CI
    participant C as quorum scan
    participant O as orchestrator
    participant R as report
    U->>C: quorum scan <target> [flags]
    C->>C: valida target ref, --log-format, --fail-on, --min-severity, --format, --baseline
    C->>C: cap de tamanho de target (RF-026)
    C->>O: orchestrator.Run(ctx, target, options)
    O-->>C: Result (Runs, Findings, Merged)
    C->>C: filter.Apply (baseline + min-severity)
    C->>R: report.Write (SARIF/JSON/XML)
    R-->>U: relatório (arquivo ou stdout)
    C->>C: --metrics (opcional) → arquivo Prometheus
    C->>U: resumo no stderr + exit code
```

**Entradas**

| Entrada | Origem | Obrigatório |
|---------|--------|-------------|
| `<target>` (1 argumento posicional) | `cobra.ExactArgs(1)` | Sim |
| Flags `--type, --scanners, --format/-f, --output/-o, --fail-on, --min-severity, --baseline, --crosswalk, --cache, --metrics, --log-format, --timeout, --offline, --quiet/-q` | CLI | Não (têm default) |
| Variáveis de ambiente `QUORUM_<SCANNER>_ARGS`, `QUORUM_MAX_OUTPUT_BYTES`, `QUORUM_MAX_TARGET_BYTES` | Ambiente | Não |

**Saídas**: relatório no formato escolhido (stdout ou arquivo), resumo de execução no stderr, arquivo de métricas opcional, exit code (0/1/2).

**Regras de negócio**
- `cobra.ExactArgs(1)`: exatamente um target é exigido; 0 ou 2+ argumentos → erro de uso (exit 2).
- O `target` é validado contra _argument injection_ antes de qualquer outra etapa (RF-027).
- Flags inválidas (ex.: `--fail-on` fora de `critical|high|medium|low`, `--format` desconhecido, `--log-format` ≠ `text|json`) abortam antes de qualquer scanner rodar.
- O comando nunca falha por causa de cache/aliases/crosswalk corrompidos — esses degradam graciosamente (ver RF-009, RF-011, RF-012).

**Dependências**: RF-002, RF-004, RF-005, RF-008, RF-014, RF-015, RF-016, RF-017, RF-018, RF-019, RF-026, RF-027.

---

## RF-002 — Inferência e seleção do tipo de target

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-002 |
| **Nome** | Inferência e seleção do tipo de target |
| **Descrição** | O tipo de target (`image`, `repo`, `k8s`) pode ser informado via `--type` ou inferido automaticamente. O tipo seleciona quais adapters são aplicáveis e como cada scanner é invocado. |
| **Prioridade** | Obrigatório |

**Fluxo / Regras de mapeamento** (`resolveTargetType` em `scan.go`)

| Valor de `--type` | Resultado |
|-------------------|-----------|
| `image` | `TargetImage` |
| `repo` / `fs` / `dir` | `TargetRepo` |
| `k8s` / `kubernetes` / `manifests` | `TargetK8s` |
| _(vazio)_ + caminho existente em disco | `TargetRepo` (inferido) |
| _(vazio)_ + caminho inexistente | `TargetImage` (inferido — assume ref de imagem) |
| qualquer outro valor | **erro** `invalid --type` (exit 2) |

**Entradas**: `--type` (string, case-insensitive), `<target>` (usado em `os.Stat` para inferência).

**Saídas**: `adapter.TargetType` resolvido, propagado para `adapter.Target{Type, Ref}`.

**Regras de negócio**
- A inferência usa `os.Stat(ref)`: existir no disco → `repo`; caso contrário → `image`.
- O tipo é case-insensitive (`strings.ToLower`).
- O tipo determina o `Supports(target)` de cada adapter (RF-004) e os argumentos de CLI de cada scanner (RF-008).

**Dependências**: RF-001, RF-027 (validação de ref). Consumido por RF-004, RF-008 e RF-026 (cap de tamanho só se aplica a `repo`/`k8s`).

---

## RF-003 — Listar scanners registrados (`list-scanners`)

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-003 |
| **Nome** | Listar scanners registrados (`list-scanners`) |
| **Descrição** | O usuário deve poder listar todos os adapters de scanner registrados e os tipos de finding que cada um cobre (capabilities). |
| **Prioridade** | Obrigatório |

**Fluxo** (`newListScannersCmd` em `root.go`): obtém `adapter.Names()`, ordena, e para cada nome imprime `nome` + lista de `Capability.Type`.

**Entradas**: nenhuma (sem argumentos nem flags próprias).

**Saídas** (stdout, uma linha por scanner, formato `%-12s %v`, ordenado alfabeticamente), os **12** scanners registrados na v0.7.4:

| Scanner | Tipos cobertos (Capabilities) |
|---------|-------------------------------|
| `checkov` | `[MISCONFIG]` |
| `conftest` | `[MISCONFIG]` |
| `dockle` | `[IMG_HARDENING]` |
| `grype` | `[VULN]` |
| `kics` | `[MISCONFIG]` |
| `kube-score` | `[K8S_POSTURE]` |
| `kubescape` | `[K8S_POSTURE]` |
| `polaris` | `[K8S_POSTURE]` |
| `regula` | `[MISCONFIG]` |
| `terrascan` | `[MISCONFIG]` |
| `tfsec` | `[MISCONFIG]` |
| `trivy` | `[VULN MISCONFIG SECRET]` |

**Regras de negócio**
- A lista vem do `registry` populado em tempo de compilação pelos `init()` de cada adapter (`adapter.Register`).
- Saída ordenada alfabeticamente por nome (`sort.Strings`); note que `kube-score` precede `kubescape` (o hífen ordena antes de `s`).
- Não verifica se o binário do scanner está instalado — lista capacidades declaradas, não disponibilidade em runtime (isso é função do RF-006 durante o scan).

**Dependências**: registro de adapters (`adapter.Register`, `adapter.Names`, `adapter.Get`, `Capabilities`).

---

## RF-004 — Seleção de scanners

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-004 |
| **Nome** | Seleção de scanners |
| **Descrição** | Por padrão todos os adapters que suportam o target são executados; o usuário pode restringir a um subconjunto via `--scanners` (lista separada por vírgula). Nomes desconhecidos são avisados, não falham o scan. |
| **Prioridade** | Obrigatório |

**Fluxo** (`splitScanners` em `scan.go` + `selectAdapters` em `orchestrator.go`)

```mermaid
flowchart TD
    A["--scanners vazio?"] -->|Sim| B["adapter.All() ordenado por nome"]
    A -->|Não| C["para cada nome (lowercase, trim)"]
    C --> D{"adapter.Get(name) existe?"}
    D -->|Sim| E["adiciona à seleção"]
    D -->|Não| F["acrescenta a 'unknown' → warning"]
    B --> G["filtra por Supports(target) no runOne"]
    E --> G
```

**Entradas**: `--scanners` (string CSV, ex.: `trivy,grype,tfsec`), `target`.

**Saídas**: conjunto de adapters a executar; lista de nomes desconhecidos (para warning).

**Regras de negócio**
- `--scanners` vazio ⇒ **todos** os 12 adapters registrados (`adapter.All()`), ordenados por nome.
- Nomes são normalizados para lowercase e _trimmed_; entradas vazias são descartadas.
- Nome inexistente ⇒ é colocado em `unknown` e emite warning `unknown scanner %q ignored (known: ...)` — **não** aborta o scan.
- Mesmo selecionado, um scanner que não suporta o tipo de target é marcado como `skipped` (ver RF-006).

**Dependências**: RF-002 (tipo de target), registro de adapters. Consumido por RF-005.

---

## RF-005 — Execução paralela (fan-out) com timeout por scanner

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-005 |
| **Nome** | Execução paralela (fan-out) com timeout por scanner |
| **Descrição** | Os scanners selecionados são executados concorrentemente (uma goroutine por scanner), cada um com um timeout individual configurável. Os resultados são coletados e agregados ao final. |
| **Prioridade** | Obrigatório |

**Fluxo** (`orchestrator.Run` + `runOne`): para cada adapter selecionado é disparada uma goroutine; um `sync.WaitGroup` aguarda todas; um `sync.Mutex` protege a coleta de `Runs` e `findings`. Após `wg.Wait()`, os runs são ordenados por nome.

**Entradas**: adapters selecionados (RF-004), `--timeout` (mapeado para `Options.PerScannerTime`, default `5m`), `context.Background()`.

**Saídas**: `[]ScannerRun` (status/duração/erro por scanner) + `[]model.Finding` agregados.

**Regras de negócio**
- Cada scanner roda com `context.WithTimeout(ctx, PerScannerTime)` quando `PerScannerTime > 0`. Estouro do prazo ⇒ status `timeout` (RF-007).
- `PerScannerTime == 0` ⇒ sem timeout adicional (só o do contexto raiz).
- A coleta concorrente é protegida por mutex; a ordem final de `Runs` é determinística (ordenada por nome) independentemente da ordem de término.
- `runCmd` trata exit code não-zero **com** saída em stdout como sucesso (vários scanners retornam não-zero ao encontrar achados); exit não-zero **sem** stdout vira erro com stderr anexado. A saída bufferizada é limitada por um cap (RF-026).

**Dependências**: RF-004, RF-006. Alimenta RF-008.

---

## RF-006 — Probe de versão e disponibilidade do scanner

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-006 |
| **Nome** | Probe de versão e disponibilidade do scanner |
| **Descrição** | Antes de rodar cada scanner, o orquestrador executa um probe de versão com timeout dedicado (60s) para detectar binário ausente, lentidão/_resource starvation_ e _kill_ por OOM, classificando o resultado em status distintos. |
| **Prioridade** | Obrigatório |

**Fluxo** (`runOne`): `Supports(target)` → se não suporta, `skipped`; senão `Version(verCtx)` com `context.WithTimeout(ctx, ProbeTime)`. O resultado do erro é classificado.

**Entradas**: adapter, target, `Options.ProbeTime` (default `defaultProbeTime = 60s`).

**Saídas**: versão do scanner (em sucesso) ou `ScannerRun.Status = "unavailable"` com mensagem de diagnóstico específica.

**Regras de negócio — classificação do probe**

| Condição | Status | Diagnóstico |
|----------|--------|-------------|
| `!Supports(target)` | `skipped` | "does not support target" |
| `verCtx.Err() == DeadlineExceeded` | `unavailable` | "version probe exceeded 60s — tool too slow / resource-starved" |
| erro contém `signal: killed` | `unavailable` | "version probe killed — likely OOM; raise memory limit" |
| outro erro (binário ausente) | `unavailable` | erro bruto ("not installed/available") |

- O probe é **generoso (60s)** por design: tools pesadas (ex.: checkov/Python) têm cold start lento, especialmente quando todos os 12 scanners sobem em paralelo em runner com pouca memória. Um budget apertado marcaria um tool funcional como `unavailable`.
- `ProbeTime <= 0` ⇒ usa `defaultProbeTime` (60s).
- Um scanner `unavailable`/`skipped` **não** contribui com findings, mas **aparece** no relatório (RF-007).

**Dependências**: RF-002, RF-004. Consumido por RF-005, RF-007.

---

## RF-007 — Status por scanner (transparência de execução)

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-007 |
| **Nome** | Status por scanner (transparência de execução) |
| **Descrição** | Cada execução de scanner é registrada com nome, versão, status, contagem de findings, duração e erro. Esse status é exibido no resumo e embutido no relatório, para que "0 findings" nunca seja confundido com "scan não rodou". |
| **Prioridade** | Obrigatório |

**Estados possíveis** (`ScannerRun.Status`):

| Status | Significado |
|--------|-------------|
| `ran` | executou com sucesso; `Findings` reflete a contagem |
| `skipped` | não suporta o tipo de target |
| `unavailable` | binário ausente, lento (timeout de probe) ou _killed_ (OOM) |
| `error` | falhou na execução (não foi timeout) — inclui `conftest` sem políticas Rego (ver RF-008) e estouro do cap de saída (RF-026) |
| `timeout` | execução excedeu `--timeout` |

**Entradas**: resultados de cada `runOne`.

**Saídas**: `Result.Runs []ScannerRun`; resumo no stderr (RF-021); bloco `scanners` no SARIF (`properties.scanners` com `name/status/version`) e equivalente em JSON/XML; métricas `quorum_scanner_up`/`quorum_scanner_findings`/`quorum_scanner_duration_seconds` (RF-023).

**Regras de negócio**
- Princípio **"0 findings is not proof of safety"**: o resumo sempre imprime a nota e os status por scanner; SARIF inclui `scannerSummary` em `properties`.
- Mensagens de erro são truncadas a 60 chars no resumo de console (a versão completa fica no relatório JSON/SARIF).

**Dependências**: RF-005, RF-006. Consumido por RF-016, RF-021, RF-023.

---

## RF-008 — Normalização canônica de achados

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-008 |
| **Nome** | Normalização canônica de achados |
| **Descrição** | Cada adapter invoca seu scanner nativo e traduz a saída para `model.Finding`, com tipo, severidade normalizada, identidade (CVE/PURL/RuleID/Resource/Location) e metadados. Nenhuma etapa posterior opera sobre JSON bruto de scanner. |
| **Prioridade** | Obrigatório |

**Tipos canônicos** (`model.FindingType`): `VULN`, `MISCONFIG`, `SECRET`, `K8S_POSTURE`, `IMG_HARDENING`.

**Normalização de severidade** (`internal/severity` + mapeadores locais de adapter): converge para `CRITICAL > HIGH > MEDIUM > LOW > INFO > UNKNOWN`.

| Função | Mapeamento |
|--------|-----------|
| `FromCVSS` | ≥9.0 CRIT · ≥7.0 HIGH · ≥4.0 MED · >0 LOW · 0 UNKNOWN |
| `FromLabel` | enums de Trivy/Grype/Checkov/KICS/Terrascan (ex.: ERROR/DANGER→HIGH, WARNING→MED, NEGLIGIBLE→INFO) |
| `FromDockle` | FATAL→HIGH · WARN→MED · INFO→LOW · PASS/SKIP/IGNORE→INFO |
| `ksSeverity` (kubescape) | derivada do `scoreFactor` 0..10: ≥9 CRIT · ≥7 HIGH · ≥4 MED · >0 LOW · else MED |
| `polarisSeverity` | danger/error→HIGH · warning→MED · else LOW |
| `kubeScoreSeverity` | grade 1..10 (1 pior): ≤3 HIGH · ≤7 MED · else LOW |
| `regulaSeverity` | critical/high/medium/low/informational; fallback `FromLabel` |

**Matriz de cobertura por adapter** (de `Supports`/`Capabilities`/`Run`) — os **12 scanners**:

| Scanner | Targets suportados (`Supports`) | Tipos produzidos (`Capabilities`) | Família (consenso) |
|---------|---------------------------------|-----------------------------------|--------------------|
| trivy | image, repo, k8s | VULN, MISCONFIG, SECRET | sca |
| grype | image, repo | VULN | sca |
| checkov | repo, k8s | MISCONFIG | iac |
| kics | repo, k8s | MISCONFIG | iac |
| terrascan | repo, k8s | MISCONFIG | iac |
| tfsec | repo, k8s | MISCONFIG | iac |
| regula | repo, k8s | MISCONFIG | iac |
| conftest | repo, k8s | MISCONFIG (policy-as-code) | policy |
| dockle | image | IMG_HARDENING | hardening |
| kubescape | k8s, repo | K8S_POSTURE | k8s |
| polaris | k8s, repo | K8S_POSTURE | k8s |
| kube-score | k8s | K8S_POSTURE | k8s |

**Entradas**: `adapter.Target`, contexto com timeout, `QUORUM_<SCANNER>_ARGS` (RF-025).

**Saídas**: `[]model.Finding` com campos populados por tipo (VULN: `VulnID/PURL/CVSS`; MISCONFIG: `RuleID/CanonicalControl/Resource/Location`; etc.).

**Regras de negócio**
- Adapters **nunca** calculam `CorrelationKey`/`Fingerprint` — isso é centralizado no correlator (RF-014).
- **Trivy** emite ids AVD diretamente; `normalizeAVD` reconstrói o prefixo `AVD-` quando versões novas o omitem (ex.: `AWS-0086` → `AVD-AWS-0086`).
- **tfsec** extrai o id AVD de seus `links` (`avdInLink`) e preenche `CanonicalControl` — assim **auto-correlaciona** com o Trivy sem depender do crosswalk.
- **dockle** usa o próprio código CIS-DI como `CanonicalControl` (já canônico) e só emite gaps acionáveis (descarta PASS/SKIP/IGNORE/INFO).
- **conftest** não tem regras embutidas: avalia **o seu próprio Rego** (default `./policy`, ou `QUORUM_CONFTEST_ARGS="--policy <dir>"`). Sem políticas ele erra e o scanner é reportado como `error` — comportamento esperado, policy-as-code é _opt-in_. `RuleID` é fixo `policy` (Rego não tem id estável), mantendo cada achado isolado; failures→HIGH, warnings→MED.
- **regula**/**polaris**/**kubescape**/**kube-score** emitem apenas resultados de falha (FAIL/`success:false`/status `failed`/grade < 10).
- `Confirmed` é setado quando o achado tem fonte autoritativa (ex.: Trivy com `DataSource`, Grype com CVE em `relatedVulnerabilities`), influenciando o consenso (RF-015).
- Segredos do Trivy são **redigidos** antes de armazenar: só um trecho do `Match` sobrevive, com tokens longos mascarados (`redactSecretText`) — o valor bruto do segredo nunca é persistido.
- Cada adapter possui contract test contra fixtures em `internal/adapter/testdata`.

**Dependências**: RF-002, RF-005, RF-025. Alimenta RF-009, RF-012, RF-014.

---

## RF-009 — Resolução de aliases de vulnerabilidade

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-009 |
| **Nome** | Resolução de aliases de vulnerabilidade |
| **Descrição** | Para findings do tipo `VULN`, o identificador é resolvido para uma forma canônica (CVE preferido) usando uma cadeia em camadas: aliases locais do scanner → cache local → OSV.dev. Garante que GHSA-xxxx (Grype) e CVE-yyyy (Trivy) para o mesmo bug correlacionem em vez de dividir. |
| **Prioridade** | Obrigatório |

**Fluxo da cadeia** (`chainResolver.Canonical`)

```mermaid
flowchart TD
    A["id + aliases do scanner"] --> B{"CVE já presente?"}
    B -->|Sim| Z["retorna CVE (upper)"]
    B -->|Não| C{"cache local tem id?"}
    C -->|Sim| Y["retorna valor cacheado"]
    C -->|Não| D{"OSV habilitado (online)?"}
    D -->|Sim| E["OSV.Aliases(id) → preferCVE"]
    D -->|Não| F["preferCVE(aliases locais)"]
    E --> G["grava no cache + retorna"]
    F --> G
```

**Entradas**: `VulnID`, `Aliases`, contexto; cliente OSV (quando online), `*cache.Store`.

**Saídas**: `VulnID` canônico (CVE > GHSA > primeiro não-vazio).

**Regras de negócio**
- Preferência: **CVE > GHSA > primeiro id não-vazio** (`preferCVE`).
- A cadeia **nunca retorna erro** — em qualquer falha (rede/HTTP), degrada para o melhor id disponível (DESIGN §7).
- OSV (`api.osv.dev/v1/vulns/{id}`) usa cliente com timeout 8s, `MaxRetries=2` (backoff exponencial 200ms base); só 429/5xx/erro de rede são _retryable_. O `id` é validado e passado por `url.PathEscape` antes de compor a URL.
- Resultados resolvidos são gravados no cache (RF-011) para idempotência entre re-scans de CI.
- Só `VULN` passa por alias; outros tipos usam crosswalk (RF-012).

**Dependências**: RF-008, RF-010 (offline), RF-011 (cache). Alimenta RF-014.

---

## RF-010 — Modo offline (OSV desligado)

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-010 |
| **Nome** | Modo offline (OSV desligado) |
| **Descrição** | A flag `--offline` desabilita toda consulta de rede à OSV.dev; a resolução de aliases passa a usar apenas aliases locais do scanner e o cache. |
| **Prioridade** | Obrigatório |

**Fluxo**: em `runScan`, `if !f.offline { osv = alias.NewOSVClient() }`; passando `nil` ao `alias.New`, a Layer 3 (OSV) é pulada.

**Entradas**: `--offline` (bool, default `false`).

**Saídas**: resolver que opera só com Layers 1 e 2.

**Regras de negócio**
- `--offline` ⇒ nenhuma chamada HTTP é feita; aliases dependem só do que o scanner reportou + cache existente.
- O estado offline é logado: `... offline=%v`.
- Recomendado em ambientes _air-gapped_ e para builds reprodutíveis.

**Dependências**: RF-009.

---

## RF-011 — Cache de aliases

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-011 |
| **Nome** | Cache de aliases |
| **Descrição** | Um armazenamento chave/valor persistente em arquivo JSON acelera e dá idempotência à resolução de aliases entre re-scans, sem dependência de banco de dados. |
| **Prioridade** | Recomendado |

**Entradas**: `--cache` (path; default `os.UserCacheDir()/quorum/aliases.json`, fallback `.quorum-cache.json`).

**Saídas**: arquivo JSON `{schemaVersion, id: canonical}` atualizado a cada `Put`, gravado com permissão `0600`.

**Regras de negócio**
- Arquivo ausente/ilegível ⇒ cache vazio, **nunca** erro (otimização, não fonte de falha).
- O cache carrega um `schemaVersion`: entradas de um schema incompatível são descartadas (o cache reinicia limpo) em vez de misturar formatos.
- Escrita atômica via `*.tmp` + `os.Rename`, com permissão `0600` (o arquivo pode conter ids de vulnerabilidade); falhas de flush são silenciosamente ignoradas.
- Seguro para uso concorrente intra-processo (`sync.RWMutex`).
- Não há TTL/expiração: entradas persistem (premissa — ver [Premissas](#premissas)).

**Dependências**: RF-009.

---

## RF-012 — Crosswalk rule → controle canônico

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-012 |
| **Nome** | Crosswalk rule → controle canônico |
| **Descrição** | Para findings `MISCONFIG`/`K8S_POSTURE`/`IMG_HARDENING`, o rule id nativo de cada scanner é mapeado para um controle canônico compartilhado (AVD, com fallback de categoria semântica), via arquivos YAML, para que misconfigs equivalentes de engines diferentes correlacionem. |
| **Prioridade** | Obrigatório |

**Fluxo** (`crosswalk.Load` + `Correlator.resolveControl`): carrega todos os `*.yaml/*.yml` de um diretório, indexa `"scanner|ruleID"` → `Resolution{Control, Category, CWE, Title}`. No enrich, se o finding já tem `CanonicalControl` (ex.: Trivy/tfsec AVD, dockle CIS-DI), mantém; senão resolve pelo `RuleID`.

**Crosswalk embarcado** (`./crosswalk`, derivado de output real dos scanners, sob o princípio _false split > false merge_):

| Arquivo | Hub canônico | Cobertura |
|---------|--------------|-----------|
| `crosswalk/aws.yaml` | AVD (AWS) | S3, IAM, EBS, Security Groups, RDS, KMS, CloudTrail, VPC flow logs |
| `crosswalk/azure.yaml` | AVD (Azure) | Storage, Key Vault |
| `crosswalk/gcp.yaml` | AVD (GCP) | bucket, firewall, SQL |
| `crosswalk/k8s.yaml` | C-#### (kubescape) | privilege-escalation, privileged, non-root, cpu/mem limits, probes, read-only-fs, linux-hardening, automount-SA, network-policy, host-network, host-PID/IPC, capabilities, secrets |

- Os hubs AWS/Azure/GCP correlacionam **checkov × kics × terrascan × tfsec × regula × trivy**; o hub k8s correlaciona **kubescape × polaris × kube-score**. `tfsec`/`trivy` já emitem AVD nativo e por isso auto-correlacionam sem entrada no crosswalk.
- **RBAC** segue _single-engine_: a análise de RBAC do kubescape exige contexto de cluster, então não é correlacionada com outros engines (documentado, não é uma lacuna do crosswalk).

**Entradas**: `--crosswalk` (diretório; default `./crosswalk`), `Scanner`, `RuleID`.

**Saídas**: `CanonicalControl` (+ `Category`/`Title`) preenchidos, ou `Unmapped=true`.

**Regras de negócio**
- Diretório ausente **não** é erro (`os.IsNotExist`) — a ferramenta roda sem crosswalk custom, e os findings ficam `Unmapped`.
- **"Never guess a match"** (DESIGN §6): sem mapeamento, o finding é isolado e marcado `Unmapped=true`; nunca é fundido por adivinhação.
- Mapeamento é case-insensitive no nome do scanner; a chave é `lower(scanner)|trim(ruleID)`.
- Finding já canônico (`CanonicalControl != ""`) não é re-resolvido.

**Dependências**: RF-008, RF-013 (fallback de diretório). Alimenta RF-014.

---

## RF-013 — Fallback automático do crosswalk bundled

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-013 |
| **Nome** | Fallback automático do crosswalk bundled |
| **Descrição** | Quando `--crosswalk` não é informado explicitamente e o `./crosswalk` padrão não existe, o sistema usa o crosswalk embarcado na imagem Docker em `/opt/quorum/crosswalk`, evitando carregar 0 regras silenciosamente em `docker run`. |
| **Prioridade** | Recomendado |

**Fluxo** (`resolveCrosswalkDir`)

| Condição | Diretório usado |
|----------|-----------------|
| `--crosswalk` passado explicitamente (`Changed`) | valor literal informado |
| default `./crosswalk` existe | `./crosswalk` |
| default ausente **e** `/opt/quorum/crosswalk` existe | `/opt/quorum/crosswalk` (bundled) |
| nenhum existe | retorna o default (carrega 0 regras) |

**Entradas**: `--crosswalk`, flag `Changed` do cobra, existência dos diretórios (`os.Stat`).

**Saídas**: diretório de crosswalk efetivo (logado: `crosswalk=%d rules (%s)`).

**Regras de negócio**
- O fallback **só** ocorre quando o usuário **não** mudou `--crosswalk` (respeita escolha explícita verbatim).
- Resolve o problema de `docker run … scan .` a partir de um workdir arbitrário onde `./crosswalk` não existe.

**Dependências**: RF-012.

---

## RF-014 — Correlação por `correlationKey` e fingerprint

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-014 |
| **Nome** | Correlação por `correlationKey` e fingerprint |
| **Descrição** | Cada finding recebe uma `correlationKey` determinística específica por tipo e um `Fingerprint = sha256(correlationKey)`. A chave é a identidade usada para agrupar findings equivalentes no consenso e para supressão/portabilidade no SARIF. |
| **Prioridade** | Obrigatório |

**Estratégias de chave por tipo** (`BuildKey`):

| Tipo | Estrutura da `correlationKey` |
|------|-------------------------------|
| `VULN` | `VULN\|UPPER(VulnID)\|nameVersion(PURL)` |
| `MISCONFIG` | `MISCONFIG\|fileBasename\|resourceType\|controlKey` |
| `K8S_POSTURE` | `K8S\|ns/kind/name\|container\|controlKey` |
| `IMG_HARDENING` | `IMGH\|controlKey` |
| `SECRET` | `SECRET\|normPath\|startLine\|lower(RuleID)` |
| _outros_ | `OTHER\|scanner\|title` |

**Entradas**: `model.Finding` enriquecido (após alias/crosswalk).

**Saídas**: `f.CorrelationKey`, `f.Fingerprint`.

**Regras de negócio**
- `controlKey` prefere `CanonicalControl`; quando `Unmapped`, usa `UNMAPPED:scanner:RuleID` para **nunca fundir** um achado não-mapeado com outro diferente (**false split > false merge**).
- `MISCONFIG` chaveia por **basename** do arquivo + tipo de recurso + controle (engines reportam paths/relatividade diferentes). Trade-off documentado: dois recursos distintos do mesmo tipo, mesmo controle e mesmo arquivo podem _over-merge_ — aceitável vs. nunca correlacionar.
- A chave é uma função **pura e determinística** dos dados normalizados.
- O `Fingerprint` é exposto no SARIF como `partialFingerprints["quorum/v1"]` (RF-016) e aceito pelo baseline (RF-017).
- Sem correlator, o orquestrador ainda aplica `BuildKey`/`Fingerprint` para permitir o agrupamento.

**Dependências**: RF-009, RF-012. Alimenta RF-015, RF-016, RF-017.

---

## RF-015 — Scoring de consenso e agregação

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-015 |
| **Nome** | Scoring de consenso e agregação |
| **Descrição** | Findings com a mesma `correlationKey` são agrupados em `MergedFinding`, com severidade agregada (máximo), lista de scanners que detectaram, `detectionCount` e um `confidence` (0..1) que pondera contagem, diversidade de engines, severidade e confirmação autoritativa. |
| **Prioridade** | Obrigatório |

**Fórmula de confiança** (`consensus.confidence`, DESIGN §9):

```
confidence = clamp01( 0.35·count + 0.25·diversity + 0.25·severity + 0.15·authoritative )
```

| Fator | Cálculo |
|-------|---------|
| `count` (0.35) | `ln(1+nScanners)/ln(5)` — retornos decrescentes |
| `diversity` (0.25) | famílias distintas de engine: 1→0.33, 2→0.66, 3+→1.0 |
| `severity` (0.25) | CRIT 1.0 · HIGH 0.8 · MED 0.5 · LOW 0.3 · INFO 0.1 |
| `authoritative` (0.15) | 1.0 se algum membro `Confirmed` ou CVE com CVSS>0; senão 0 |

**Famílias de engine** (`scannerCategory`): `sca` = trivy/grype · `iac` = checkov/kics/terrascan/tfsec/regula · `policy` = conftest · `k8s` = kubescape/polaris/kube-score · `hardening` = dockle. Um scanner fora do mapa recebe família `other:<name>` (isolado).

**Entradas**: `[]model.Finding` com `CorrelationKey`.

**Saídas**: `[]model.MergedFinding` (`Title`, `Severity` máx, `DetectedBy`, `DetectionCount`, `Confidence`, `Unmapped`, `Members`, `Fingerprint`), ordenado por (severidade ↓, confidence ↓, detectionCount ↓, key ↑).

**Regras de negócio**
- `DetectionCount` = número de scanners **distintos** (não de findings brutos).
- Diversidade de engines pesa mais que repetição da mesma família: 2 engines de famílias diferentes valem mais que 2 do mesmo grupo (ex.: checkov + terrascan, ambos `iac`, contam como 1 família).
- `Unmapped` propaga se **qualquer** membro for unmapped.
- Severidade agregada é o **máximo** entre os membros (`severity.Max`).
- Ordenação estável e determinística para relatórios reproduzíveis.

**Dependências**: RF-014. Alimenta RF-016, RF-017, RF-018, RF-019, RF-023.

---

## RF-016 — Emissão de relatório SARIF/JSON/XML

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-016 |
| **Nome** | Emissão de relatório SARIF/JSON/XML |
| **Descrição** | O resultado consolidado é serializado em um de três formatos: SARIF 2.1.0 (primário), JSON ou XML. O SARIF carrega fingerprints portáveis, propriedades de consenso e o resumo de scanners. |
| **Prioridade** | Obrigatório |

**Fluxo** (`report.ParseFormat` + `report.Write`): valida `--format` e despacha para `writeSARIF`/`writeJSON`/`writeXML`.

**Entradas**: `--format/-f` (`sarif|json|xml`, default `sarif`), `*orchestrator.Result`.

**Saídas — SARIF (primário)**:

| Elemento SARIF | Origem |
|----------------|--------|
| `runs[].tool.driver` | nome `quorum`, `version` (build-time), `rules` por finding |
| `results[].ruleId` | CVE (VULN) / CanonicalControl / RuleID / correlationKey |
| `results[].level` | CRIT/HIGH→`error`, MED→`warning`, demais→`note` |
| `results[].partialFingerprints["quorum/v1"]` | `Fingerprint` (sha256) |
| `results[].properties` | `detectedBy`, `detectionCount`, `confidence`, `severity`, `correlationKey`, `unmapped` |
| `runs[].properties.scanners` | resumo `name/status/version` (RF-007) |

**Regras de negócio**
- `--format` inválido ⇒ erro `unknown format` (exit 2), antes de rodar scanners.
- SARIF usa schema 2.1.0; `SetEscapeHTML(false)` para preservar caracteres em URIs.
- Regras SARIF são deduplicadas por `ruleId` e ordenadas.
- JSON inclui detalhe bruto canônico (`Result.Findings`); XML é a forma alternativa estruturada.

**Dependências**: RF-015, RF-007. Consumido por RF-020.

---

## RF-017 — Baseline de supressão (`.quorumignore`)

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-017 |
| **Nome** | Baseline de supressão (`.quorumignore`) |
| **Descrição** | Um arquivo de baseline lista findings conhecidos/aceitos a suprimir, por `Fingerprint` **ou** `correlationKey` (um por linha). Findings suprimidos são removidos do relatório e do _gating_, mas a supressão é sempre logada. |
| **Prioridade** | Obrigatório |

**Fluxo** (`filter.LoadBaseline` + `Baseline.Has` + `filter.Apply`): carrega ids (lowercase), ignora linhas em branco e comentários `#` (inclusive trailing `# nota`); um `MergedFinding` casa se seu fingerprint OU correlationKey está no conjunto.

**Entradas**: `--baseline` (path; default `.quorumignore`), `MergedFinding`.

**Saídas**: lista filtrada (`Result.Kept`) + contador `SuppressedBaseline`.

**Regras de negócio**
- Arquivo ausente: se `--baseline` **não** foi mudado, baseline vazio (silencioso); se foi mudado explicitamente e não existe ⇒ **erro** `baseline file not found` (exit 2).
- Casa por `Fingerprint` **ou** `correlationKey` — o usuário pode copiar qualquer um do relatório.
- Comparação case-insensitive.
- Supressões são logadas (`filtered: %d suppressed by baseline ...`) — **"a suppressed finding is still a finding"** (DESIGN §14).

**Dependências**: RF-014, RF-015.

---

## RF-018 — Filtro de severidade mínima (`--min-severity`)

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-018 |
| **Nome** | Filtro de severidade mínima (`--min-severity`) |
| **Descrição** | Findings abaixo da severidade mínima informada são removidos do relatório **e** do _gating_, reduzindo ruído em CI. |
| **Prioridade** | Obrigatório |

**Fluxo** (`severity.Parse` + `filter.Apply`): findings com `severity.AtLeast(m.Severity, minSeverity) == false` são descartados (quando `minSeverity != UNKNOWN`).

**Entradas**: `--min-severity` (`critical|high|medium|low`).

**Saídas**: lista filtrada + contador `SuppressedSeverity`.

**Regras de negócio**
- Valor inválido ⇒ erro `invalid --min-severity` (exit 2).
- Ausente ⇒ `SevUnknown` ⇒ filtro desabilitado (mantém tudo).
- Aplicado **após** o consenso e **antes** do _gating_ (RF-019), então afeta o exit code.
- Contagem de descartes é logada junto com a supressão por baseline.

**Dependências**: RF-015, `internal/severity`.

---

## RF-019 — Gate de falha (`--fail-on`) e exit codes

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-019 |
| **Nome** | Gate de falha (`--fail-on`) e exit codes |
| **Descrição** | Quando `--fail-on` é informado, o processo termina com exit code 1 se algum finding (após filtros) atingir ou exceder a severidade limite. Os exit codes são o contrato de integração com CI/CD. |
| **Prioridade** | Obrigatório |

**Contrato de exit codes**

| Exit | Significado |
|------|-------------|
| `0` | OK — sucesso, ou nenhum finding atingiu `--fail-on` |
| `1` | Gate disparou — algum finding ≥ `--fail-on` |
| `2` | Erro de uso/runtime (flag inválida, baseline ausente explícito, target inválido, cap de tamanho excedido, erro de orquestração) |

**Fluxo**: após emitir relatório, resumo e métricas, calcula `worstSeverity(res)`; se `severity.AtLeast(worst, failThreshold)` ⇒ `os.Exit(1)`.

**Entradas**: `--fail-on` (`critical|high|medium|low`).

**Saídas**: exit code; log `gate: found %s finding >= --fail-on %s → exit 1`.

**Regras de negócio**
- Valor inválido ⇒ erro `invalid --fail-on` (exit 2).
- O gate considera apenas findings que **sobreviveram** a baseline (RF-017) e min-severity (RF-018).
- Sem `--fail-on`, o scan nunca retorna 1 por causa de findings (exit 0), só 2 em erro.
- Exit 2 é produzido pelo `main.go` quando `Execute()` retorna erro.

**Dependências**: RF-015, RF-017, RF-018.

---

## RF-020 — Saída em arquivo ou stdout

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-020 |
| **Nome** | Saída em arquivo ou stdout |
| **Descrição** | O relatório é escrito em stdout por padrão ou em um arquivo via `--output/-o`; o caminho é normalizado e diretórios intermediários são criados automaticamente. |
| **Prioridade** | Obrigatório |

**Fluxo** (`emit`): renderiza para buffer; se `--output` vazio ⇒ `cmd.OutOrStdout()`; senão `filepath.Clean(output)` + `os.MkdirAll(dir, 0o755)` + `os.WriteFile` com permissão **`0600`**.

**Entradas**: `--output/-o` (path; default stdout).

**Saídas**: relatório no destino escolhido.

**Regras de negócio**
- O caminho é normalizado com `filepath.Clean` (colapsa segmentos `./` e `../`).
- O diretório do arquivo é criado com `os.MkdirAll(..., 0o755)` se não existir.
- O relatório é escrito com permissão **`0600`** (owner-only): pode carregar detalhe sensível de findings, então não deve ser world-readable por padrão.
- stdout permite _piping_; o resumo e os logs vão para **stderr** (RF-021), nunca poluindo a saída do relatório.

**Dependências**: RF-016.

---

## RF-021 — Resumo de console e logs de progresso

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-021 |
| **Nome** | Resumo de console e logs de progresso |
| **Descrição** | Durante e após o scan, o Quorum imprime no stderr logs de progresso e um resumo final com status por scanner, contagens por severidade, findings multi-detectados, tempo decorrido e a nota de segurança. `--quiet/-q` suprime essa saída. |
| **Prioridade** | Recomendado |

**Entradas**: `--quiet/-q` (bool), `--log-format` (RF-024), `*orchestrator.Result`.

**Saídas** (stderr): linhas de progresso (formato `text` `[quorum] ...` ou `json`, conforme RF-024) e bloco `── quorum summary ──` com:
- status/versão/findings por scanner;
- total após consenso e quantos multi-detectados (`DetectionCount > 1`);
- contagens `CRIT/HIGH/MED/LOW/INFO`;
- tempo decorrido;
- nota: _"0 findings is not proof of safety — see scanner statuses above."_

**Regras de negócio**
- `--quiet` suprime **tanto** os logs de progresso quanto o resumo (mas não o relatório de RF-020 nem o exit code).
- Todos os logs vão para **stderr**, mantendo stdout limpo para o relatório.
- O bloco `── quorum summary ──` é sempre em texto tabular (não muda com `--log-format`); só as linhas de progresso `logf` respeitam `text|json`.

**Dependências**: RF-007, RF-015, RF-024.

---

## RF-022 — Versão da ferramenta

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-022 |
| **Nome** | Versão da ferramenta |
| **Descrição** | O Quorum reporta sua versão (flag `--version` do cobra), sobrescrita em build-time via `-ldflags "-X main.version=..."`, também estampada no driver SARIF. |
| **Prioridade** | Recomendado |

**Entradas**: `--version` (cobra), variável `version` (build-time).

**Saídas**: string de versão no stdout; `Version` propagado para `report.Version` (driver SARIF e namespace `quorum/v1`).

**Regras de negócio**
- Default em código é `0.1.0`; releases sobrescrevem via GoReleaser/ldflags (a release atual é **v0.7.4**).

**Dependências**: nenhuma.

---

## RF-023 — Exportação de métricas Prometheus (`--metrics`)

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-023 |
| **Nome** | Exportação de métricas Prometheus (`--metrics`) |
| **Descrição** | Quando `--metrics <arquivo>` é informado, o Quorum grava métricas no formato _textfile_ do Prometheus (para o Node Exporter textfile collector ou push gateway), permitindo observabilidade de execuções de scan em CI. |
| **Prioridade** | Recomendado |

**Fluxo** (`writeMetricsFile` → `report.WriteMetrics`): após emitir o relatório e o resumo, se `--metrics` não é vazio, o caminho é `filepath.Clean`, o diretório é criado (`0o755`), e o arquivo é escrito com permissão **`0644`** (métricas são contagens não-sensíveis, feitas para scrape). Falha na escrita ⇒ erro `writing metrics` (exit 2).

**Entradas**: `--metrics` (path; default vazio = desabilitado), `*orchestrator.Result`.

**Saídas** (arquivo texto Prometheus):

| Métrica | Tipo | Descrição |
|---------|------|-----------|
| `quorum_scan_duration_seconds` | gauge | tempo total (wall-clock) do scan |
| `quorum_scanner_up{scanner,status}` | gauge | 1 se `status == ran`, senão 0 (skipped/unavailable/error/timeout) |
| `quorum_scanner_findings{scanner}` | gauge | findings brutos por scanner (pré-consenso) |
| `quorum_scanner_duration_seconds{scanner}` | gauge | duração por scanner |
| `quorum_findings_after_consensus` | gauge | findings restantes após o merge de consenso |

**Regras de negócio**
- `--metrics` vazio ⇒ nenhum arquivo é escrito (recurso opt-in).
- Métricas são gravadas **após** o relatório e o resumo, mas **antes** do gate (RF-019), então existem mesmo quando o processo termina com exit 1.
- Permissão `0644` (não-sensível), em contraste com o relatório `0600` (RF-020).

**Dependências**: RF-007, RF-015. Componente: `internal/report/metrics.go`.

---

## RF-024 — Formato do log de progresso (`--log-format`)

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-024 |
| **Nome** | Formato do log de progresso (`--log-format`) |
| **Descrição** | As linhas de progresso no stderr podem ser emitidas em texto legível (`[quorum] ...`) ou em JSON estruturado (`{ts, level, msg}`), para ingestão por coletores de log em pipelines CI. |
| **Prioridade** | Recomendado |

**Fluxo** (closure `logf` em `runScan`): se `--quiet`, não emite nada; se `--log-format json`, serializa `{ts (RFC3339 UTC), level:"info", msg}` e imprime uma linha JSON; senão imprime `[quorum] <msg>`.

**Entradas**: `--log-format` (string; default `text`; aceita `text|json`).

**Saídas**: linhas de progresso no stderr no formato escolhido.

**Regras de negócio**
- Valor inválido (≠ `text`/`json`) ⇒ erro `invalid --log-format` (exit 2), validado logo após resolver o tipo de target.
- Aplica-se apenas às linhas `logf` de progresso; o resumo `── quorum summary ──` (RF-021) permanece tabular.
- `--quiet` tem precedência: nenhum log é emitido, independentemente do `--log-format`.

**Dependências**: RF-021.

---

## RF-025 — Passthrough de argumentos por scanner (`QUORUM_<SCANNER>_ARGS`)

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-025 |
| **Nome** | Passthrough de argumentos por scanner |
| **Descrição** | O operador pode injetar argumentos extras de CLI em um scanner específico via a variável de ambiente `QUORUM_<NOME>_ARGS`, sem modificar o adapter — para ampliar cobertura (frameworks/checks extras) ou passar credenciais de plataforma. |
| **Prioridade** | Recomendado |

**Fluxo** (`extraArgs` + `splitArgs` em `adapter.go`): cada adapter, ao montar sua linha de comando, faz `args = append(args, extraArgs("<name>")...)` **antes** do `target.Ref`. `extraArgs` lê `QUORUM_<UPPER(NAME)>_ARGS`, e `splitArgs` divide o valor no estilo shell (em espaços, respeitando aspas simples e duplas; sem escape nem expansão de variável).

**Entradas**: variáveis de ambiente `QUORUM_TRIVY_ARGS`, `QUORUM_CHECKOV_ARGS`, `QUORUM_CONFTEST_ARGS`, etc. (uma por scanner registrado).

**Saídas**: argumentos extras concatenados à invocação nativa do scanner.

**Regras de negócio**
- O valor é **controlado pelo operador** (quem roda o container/CLI) — mesmo nível de confiança das próprias flags.
- Exemplos de uso: `QUORUM_CHECKOV_ARGS="--bc-api-key <key>"` destrava políticas Prisma Cloud/Bridgecrew; `QUORUM_CONFTEST_ARGS="--policy <dir>"` aponta o Rego do conftest; `QUORUM_TRIVY_ARGS` amplia frameworks/scanners.
- A divisão respeita aspas: `--policy "/path com espaço"` vira um único argumento.
- Ausência/valor vazio ⇒ nenhum argumento extra (`nil`).

**Dependências**: RF-008. Componente: `internal/adapter/adapter.go` (`extraArgs`, `splitArgs`).

---

## RF-026 — Caps de DoS: tamanho de saída e de target

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-026 |
| **Nome** | Caps de DoS: tamanho de saída e de target |
| **Descrição** | Dois _caps_ protegem o processo contra exaustão de memória/recursos: o volume de stdout bufferizado por scanner e o tamanho on-disk de um target de filesystem. Ambos têm defaults altos e são ajustáveis/desabilitáveis por variável de ambiente. |
| **Prioridade** | Obrigatório |

**Cap de saída de scanner** (`capWriter` + `maxOutputBytes` em `adapter.go`)

| Aspecto | Valor |
|---------|-------|
| Default | `512 MiB` (`defaultMaxOutputBytes`) |
| Override | `QUORUM_MAX_OUTPUT_BYTES` (bytes; deve ser > 0) |
| Comportamento | `capWriter` bufferiza até o limite e descarta o resto sem bloquear o pipe do processo-filho; ao final, se houve estouro, `runCmd` retorna erro `output exceeded N bytes — aborting to avoid OOM` e o scanner fica `error` (RF-007) |

**Cap de tamanho de target** (`checkTargetSize` + `defaultMaxTargetBytes` em `scan.go`)

| Aspecto | Valor |
|---------|-------|
| Default | `20 GiB` (`defaultMaxTargetBytes`) |
| Override | `QUORUM_MAX_TARGET_BYTES` (bytes; `0` desabilita) |
| Escopo | apenas targets `repo`/`k8s` (locais); `image` é pulado (sem árvore local) |
| Comportamento | `filepath.WalkDir` soma o tamanho de arquivos regulares e **para assim que** o cap é cruzado (repos normais pagam só um _stat pass_ leve); estouro ⇒ erro `target %q exceeds the N-byte size cap` (exit 2) |

**Entradas**: `QUORUM_MAX_OUTPUT_BYTES`, `QUORUM_MAX_TARGET_BYTES`, target.

**Saídas**: abortagem limpa (erro) quando um cap é excedido.

**Regras de negócio**
- Valor inválido de `QUORUM_MAX_TARGET_BYTES` (não-inteiro) ⇒ erro `invalid QUORUM_MAX_TARGET_BYTES`.
- `QUORUM_MAX_TARGET_BYTES <= 0` ⇒ cap desabilitado.
- Valor inválido/≤0 de `QUORUM_MAX_OUTPUT_BYTES` ⇒ ignorado (mantém default de 512 MiB).
- Entradas ilegíveis durante o walk são puladas (não abortam o scan).
- O cap de target roda **antes** do fan-out; o cap de saída roda **durante** cada `runCmd`.

**Dependências**: RF-002 (tipo de target), RF-005 (execução). Componentes: `internal/adapter/adapter.go`, `cmd/quorum/scan.go`.

---

## RF-027 — Validação do target (argument injection)

| Campo | Conteúdo |
|-------|----------|
| **ID** | RF-027 |
| **Nome** | Validação do target (argument injection) |
| **Descrição** | O `target` posicional é validado antes de ser repassado a qualquer scanner: um valor iniciado por `-` é recusado, pois um scanner downstream poderia interpretá-lo como flag de CLI (argument injection). |
| **Prioridade** | Obrigatório |

**Fluxo** (`validateTargetRef` em `scan.go`, chamado no início de `runScan`): se `strings.HasPrefix(ref, "-")`, retorna erro; senão segue.

**Entradas**: `<target>` (argumento posicional).

**Saídas**: erro `invalid target %q: must not start with '-'` (exit 2), sugerindo `./-name` para um caminho literal; ou prossegue.

**Regras de negócio**
- Nenhuma referência de imagem real nem caminho legítimo começa com `-`; um path assim deve ser passado como `./-name`.
- A validação é a **primeira** etapa de `runScan`, antes da inferência de tipo, dos caps e do fan-out.

**Dependências**: RF-001. Precede RF-002.

---

## Rastreabilidade: RF → componente de código

| RF | Arquivos-chave |
|----|----------------|
| RF-001, RF-020 | `cmd/quorum/scan.go` (`runScan`, `emit`) |
| RF-002 | `cmd/quorum/scan.go` (`resolveTargetType`) |
| RF-003, RF-022 | `cmd/quorum/root.go`, `cmd/quorum/main.go` |
| RF-004, RF-005, RF-006, RF-007 | `internal/orchestrator/orchestrator.go` |
| RF-008 | `internal/adapter/*.go` (12 adapters), `internal/model/model.go`, `internal/severity/severity.go`, `internal/purl` |
| RF-009, RF-010 | `internal/alias/resolver.go`, `internal/alias/osv.go` |
| RF-011 | `internal/cache/store.go` |
| RF-012, RF-013 | `internal/crosswalk/crosswalk.go`, `internal/correlate/correlate.go`, `crosswalk/*.yaml`, `cmd/quorum/scan.go` |
| RF-014 | `internal/correlate/key.go`, `internal/correlate/correlate.go` |
| RF-015 | `internal/consensus/consensus.go` |
| RF-016 | `internal/report/{report,sarif,json,xml}.go` |
| RF-017, RF-018 | `internal/filter/filter.go` |
| RF-019 | `cmd/quorum/scan.go` (`worstSeverity`, gate), `cmd/quorum/main.go` |
| RF-021 | `cmd/quorum/scan.go` (`printSummary`, `logf`) |
| RF-023 | `cmd/quorum/scan.go` (`writeMetricsFile`), `internal/report/metrics.go` |
| RF-024 | `cmd/quorum/scan.go` (`logf`, validação de `--log-format`) |
| RF-025 | `internal/adapter/adapter.go` (`extraArgs`, `splitArgs`) |
| RF-026 | `internal/adapter/adapter.go` (`capWriter`, `maxOutputBytes`), `cmd/quorum/scan.go` (`checkTargetSize`) |
| RF-027 | `cmd/quorum/scan.go` (`validateTargetRef`) |

---

## Itens fora de escopo (N/A)

O template enterprise prevê capacidades que **não existem** no Quorum por decisão arquitetural ("CLI/Docker only"). Estas são declaradas N/A com justificativa:

| Capacidade | Status | Justificativa técnica |
|------------|--------|-----------------------|
| Frontend web / painel | **N/A** | O produto é _panel-less_ e CI/CD-first (`root.go`: "No panel, no daemon"). A saída é relatório (SARIF/JSON/XML) + exit code + métricas Prometheus (RF-023). |
| Banco de dados relacional | **N/A** | Persistência limita-se ao cache JSON de aliases (`internal/cache`), explicitamente "without pulling in a CGO database". |
| API REST / HTTP server | **N/A** | Não há servidor; a única chamada de rede de saída é a OSV.dev para aliases (RF-009). `--metrics` grava um **arquivo** local, não expõe endpoint. |
| Autenticação / contas de usuário | **N/A** | Sem multiusuário; a ferramenta roda no contexto do processo CI/desenvolvedor. |
| IA / LLM | **N/A** | A correlação/consenso é determinística (chaves + fórmula), sem modelos de ML. |
| Orquestração de cloud/K8s em runtime | **N/A** | `k8s` é um **tipo de target** (manifests/cluster a escanear), não um runtime do próprio Quorum. |

> **Propostas futuras** (claramente separadas do as-is): TTL/expiração no cache de aliases; exportador de baseline (gerar `.quorumignore` a partir de um relatório); formato de saída adicional (ex.: SARIF + sumário Markdown); correlação de RBAC multi-engine (hoje _single-engine_, RF-012). Nada disso está implementado em v0.7.4.

---

## Cross-links

- Modelo de dados, matriz de correlação (§6), matemática do consenso (§9) e status de scanner (§14): ver `DESIGN.md` na raiz do repositório.
- Documentos relacionados desta suíte: [01-visao-geral](01-visao-geral.md) · [03-requisitos-nao-funcionais](03-requisitos-nao-funcionais.md) · [04-arquitetura](04-arquitetura.md).
- Documentação publicada (MkDocs Material) no GitHub Pages; notas de terceiros em `THIRD_PARTY_NOTICES.md`.

---

## Premissas

1. **Versão de referência**: o documento descreve o comportamento **as-is** da v0.7.4 (revisão 2026-07-04); a constante `version` em `root.go` ainda é `0.1.0` por ser sobrescrita em build-time (RF-022), o que assumimos ser intencional (GoReleaser/ldflags injetam `v0.7.4`).
2. **Capabilities vs. disponibilidade**: `list-scanners` (RF-003) reporta capacidades **declaradas** nos 12 adapters, não disponibilidade real do binário — a disponibilidade só é verificada durante o `scan` (RF-006).
3. **`polaris`/`kube-score` agora registrados**: na v0.2.3, `polaris` existia apenas em `scannerCategory` sem adapter. Na v0.7.4, `polaris`, `kube-score` e `kubescape` são adapters registrados que produzem `K8S_POSTURE` e são correlacionados pelo hub k8s do crosswalk (`crosswalk/k8s.yaml`).
4. **Cobertura de targets por adapter**: a matriz de RF-008 reflete os métodos `Supports`/`Capabilities` lidos diretamente do código; divergências entre `Supports` (o que roda) e `Capabilities` (o que `list-scanners` mostra) foram preservadas — ex.: `kubescape` e `polaris` têm `Supports` repo+k8s, mas declaram capability apenas de `K8S_POSTURE` para k8s.
5. **`conftest` é opt-in**: sem políticas Rego (default `./policy` ou `QUORUM_CONFTEST_ARGS="--policy ..."`), o conftest erra e é reportado como `error` (RF-007/RF-008) — comportamento esperado de policy-as-code, não um defeito.
6. **RBAC single-engine**: a correlação de RBAC não é multi-engine porque a análise de RBAC do kubescape exige contexto de cluster (RF-012); é uma decisão de design documentada, não uma lacuna do crosswalk.
7. **Cache sem expiração**: o `internal/cache` não implementa TTL (versionado por `schemaVersion`); assume-se que o usuário gerencia/limpa o arquivo manualmente quando necessário (listado como proposta futura). Observação correlata: o DB do grype é pré-cacheado com `GRYPE_DB_VALIDATE_AGE=false` (não expira) no supply chain da imagem — fora do escopo deste doc de RF.
8. **Nomes de documentos cruzados** (`01-...`, `03-...`, `04-...`) seguem a convenção numérica da suíte de docs, hoje publicada em GitHub Pages.
9. **OSV.dev como única dependência de rede**: assume-se que nenhuma outra etapa do pipeline faz I/O de rede; `--offline` (RF-010) é suficiente para operação _air-gapped_.
10. **`--timeout` mapeia para timeout por scanner** (`PerScannerTime`), não para o scan inteiro; o `ProbeTime` (60s) é separado e não é exposto como flag de CLI na v0.7.4.
11. **Caps com defaults altos**: `QUORUM_MAX_OUTPUT_BYTES` (512 MiB) e `QUORUM_MAX_TARGET_BYTES` (20 GiB) são guardas de DoS (RF-026) muito acima de qualquer uso real; assume-se que operadores só os ajustam em casos extremos.
12. **`QUORUM_<SCANNER>_ARGS` é confiável**: o passthrough (RF-025) assume o mesmo nível de confiança das flags de CLI (operador controla o ambiente do container/CLI).
