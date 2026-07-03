# Backend

O "backend" do **Quorum** (v0.7.4) é o conjunto de pacotes Go que compõem a CLI/Docker.
Não existe servidor de aplicação, processo de longa duração (daemon) nem API HTTP: o backend
é uma biblioteca de pacotes `internal/*` orquestrada por um binário de linha de comando
(`cmd/quorum`). Cada execução de `quorum scan` é um processo efêmero que faz fan-out de
**12 scanners externos** (trivy, grype, checkov, kics, dockle, kubescape, polaris, kube-score,
terrascan, tfsec, regula, conftest), normaliza tudo para o modelo canônico `model.Finding`,
resolve aliases de vulnerabilidade, correlaciona findings equivalentes, calcula um score de
consenso e emite um relatório SARIF/JSON/XML (opcionalmente também métricas Prometheus). O
princípio de design que permeia todo o código é **"false split > false merge"** (preferir nunca
fundir dois findings distintos a fundir incorretamente dois findings diferentes) e **"0 findings
is not proof of safety"** (ausência de resultados nunca equivale a segurança comprovada).

Este documento mapeia o template enterprise de "Backend" (Camadas, Serviços, Repositories,
Controllers, Middlewares, Workers, Jobs, Cache, Fila/Mensageria) sobre a realidade do código.
Quando o template pede um conceito típico de aplicações web/distribuídas que **não existe**
neste produto, o item é marcado como **N/A** com justificativa técnica.

Documentos relacionados: [Arquitetura](04-arquitetura.md) · [Modelo de dados](05-modelo-de-dados.md)
· [CLI / Comandos](06-interfaces-cli-e-formatos.md) · este arquivo é a referência canônica do código Go.

> Revisão: 2026-07-04 · versão de referência: **v0.7.4**.

---

## 1. Visão geral em camadas

O backend é estritamente em camadas, com dependências apontando **sempre para dentro** (do
binário CLI para o domínio). Nenhum pacote de domínio importa `cmd/quorum`, e o pacote
`model` não importa ninguém — é o núcleo estável que todos compartilham.

```mermaid
flowchart TD
    subgraph CLI["Camada de Entrada (Controllers) — cmd/quorum"]
        MAIN[main.go]
        ROOT[root.go<br/>cobra root + list-scanners]
        SCAN[scan.go<br/>comando scan + guardas de DoS]
    end

    subgraph APP["Camada de Aplicação / Orquestração"]
        ORCH[orchestrator<br/>fan-out + status por scanner]
    end

    subgraph SVC["Camada de Serviços de Domínio"]
        CORR[correlate<br/>identidade + chave]
        CONS[consensus<br/>agrupamento + score]
        ALIAS[alias<br/>resolução CVE/GHSA]
        CW[crosswalk<br/>rule -> controle canônico]
        FILT[filter<br/>baseline + min-severity]
        REP[report<br/>SARIF/JSON/XML + métricas]
    end

    subgraph GW["Camada de Gateways (Repositories)"]
        AD[adapter<br/>wrappers dos 12 scanners CLI]
        CACHE[cache<br/>KV em arquivo JSON]
        OSV[alias/osv<br/>cliente OSV.dev HTTP]
    end

    subgraph CORE["Núcleo / Utilitários puros"]
        MODEL[model<br/>Finding / MergedFinding]
        SEV[severity<br/>tabela de normalização]
        PURL[purl<br/>identidade de pacote]
    end

    EXT[(Scanners OSS<br/>trivy/grype/checkov/kics/<br/>dockle/kubescape/polaris/<br/>kube-score/terrascan/tfsec/<br/>regula/conftest)]
    NET[(OSV.dev API)]
    FS[(Filesystem:<br/>cache, crosswalk YAML,<br/>policy Rego, .quorumignore,<br/>output, metrics)]

    MAIN --> ROOT --> SCAN
    SCAN --> ORCH
    SCAN --> CORR & FILT & REP & CW & ALIAS & CACHE
    ORCH --> AD
    ORCH --> CORR
    ORCH --> CONS
    CORR --> ALIAS & CW
    ALIAS --> CACHE & OSV
    AD --> EXT
    OSV --> NET
    CACHE --> FS
    CW --> FS
    REP --> FS
    SCAN -.modelo compartilhado.-> MODEL
    CORR & CONS & FILT & REP & AD --> MODEL
    AD & CONS --> SEV
    AD & CORR --> PURL
```

### Tabela de camadas

| Camada | Pacote(s) | Responsabilidade | Depende de |
| --- | --- | --- | --- |
| Entrada (Controllers) | `cmd/quorum` | Parsing de flags (cobra), validação/inferência de alvo, guardas de DoS (tamanho de alvo, argument injection), montagem das dependências, exit codes | toda a camada de aplicação/serviços |
| Aplicação / Orquestração | `internal/orchestrator` | Selecionar adapters, fan-out paralelo, timeout/probe, coletar findings, disparar enrich+consensus | adapter, correlate, consensus, model |
| Serviços de domínio | `correlate`, `consensus`, `alias`, `crosswalk`, `filter`, `report` | Lógica de negócio: identidade, score, resolução de aliases/controles, supressão, serialização (relatório + métricas) | model, severity, purl, cache, osv |
| Gateways (Repositories) | `adapter`, `cache`, `alias/osv` | Acesso a recursos externos: processos CLI, arquivo de cache, HTTP OSV | model, severity, purl |
| Núcleo / utilitários | `model`, `severity`, `purl` | Tipos canônicos e funções puras sem efeitos colaterais | nada (model é folha) |

> Regra de ouro do repo (`internal/model/model.go`): *"Nothing in the pipeline operates on a
> scanner's raw JSON — every adapter normalizes into Finding, and every later stage speaks
> Finding and MergedFinding only."* O `Raw map[string]any` é mantido mas marcado `json:"-"`
> (não serializado por padrão).

---

## 2. Pipeline de execução (do comando ao relatório)

O caminho completo de uma execução de `scan`, com os pacotes responsáveis por cada etapa:

```mermaid
sequenceDiagram
    participant U as Usuário/CI
    participant C as cmd/quorum (scan.go)
    participant O as orchestrator
    participant A as adapters (goroutines)
    participant E as correlate (Correlator)
    participant K as consensus
    participant F as filter
    participant R as report

    U->>C: quorum scan <target> [flags]
    C->>C: validateTargetRef / resolveTargetType / checkTargetSize
    C->>C: Parse(fail-on,min-sev) / valida log-format
    C->>C: LoadBaseline / crosswalk.Load / cache.Open
    C->>C: correlate.New(alias.New(cache,osv), crosswalk)
    C->>O: orchestrator.Run(ctx, target, Options)
    par fan-out paralelo
        O->>A: probe Version() (timeout 60s)
        A-->>O: ran|skipped|unavailable|error|timeout
        O->>A: Run() (timeout = --timeout, output com cap)
        A-->>O: []model.Finding
    end
    O->>E: Enrich(ctx, allFindings)
    E->>E: resolveVuln (alias) / resolveControl (crosswalk)
    E->>E: BuildKey + Fingerprint (sha256)
    O->>K: consensus.Merge(allFindings)
    K-->>O: []MergedFinding (score + ordenação)
    O-->>C: Result{Runs, Findings, Merged}
    C->>F: filter.Apply(min-severity, baseline)
    C->>R: report.Write(SARIF|JSON|XML) [+ WriteMetrics]
    C->>U: relatório + summary + exit code (0/1/2)
```

Etapas em prosa:

1. **Controller** (`scan.go`) valida flags, rejeita alvos maliciosos (prefixo `-`), aplica o cap
   de tamanho de alvo, infere o tipo de alvo, carrega baseline/crosswalk/cache e injeta as
   dependências no `Correlator`.
2. **Orchestrator** seleciona os adapters que suportam o alvo, executa cada um numa goroutine,
   faz a *version probe* e a execução com timeout (e cap de stdout), e coleta os `Finding` canônicos.
3. **Correlate** enriquece (resolve aliases para VULN, controles para MISCONFIG/K8S_POSTURE/
   IMG_HARDENING) e estampa `CorrelationKey` + `Fingerprint`.
4. **Consensus** agrupa por `CorrelationKey` e calcula `Confidence`/`DetectionCount`.
5. **Filter** aplica `--min-severity` e o baseline `.quorumignore`.
6. **Report** serializa o relatório e, se `--metrics` foi passado, escreve as métricas Prometheus;
   o controller decide o exit code via `--fail-on`.

---

## 3. Serviços (lógica de domínio)

Os "serviços" do template correspondem aos pacotes de domínio. Nenhum deles tem estado global
mutável de longa duração; são funções/objetos instanciados por execução.

### 3.1 `internal/orchestrator` — serviço de orquestração

Arquivo-chave: `orchestrator.go`. Expõe `Run(ctx, target, Options) (*Result, error)`.

- `Options` carrega: `Scanners []string`, `PerScannerTime` (timeout por scanner), `ProbeTime`
  (timeout da version probe, default `60s` via `defaultProbeTime`), `Correlator` e `Logf`.
- `Result` agrega `Runs []ScannerRun`, `Findings []model.Finding` (cru, para detalhe JSON),
  `Merged []model.MergedFinding`, `Duration`.
- `ScannerRun.Status` assume **`ran | skipped | unavailable | error | timeout`** — a
  transparência de status é deliberada: *"0 vulns must never look like scan didn't run"*.
- `runOne` distingue causas de falha da probe: timeout (`DeadlineExceeded`),
  morto por sinal/OOM (`killedSignal` detecta `"signal: killed"`) e binário ausente, emitindo
  mensagens de erro acionáveis (ex.: "raise the container's memory limit").
- Quando `Correlator == nil`, o orchestrator ainda calcula `CorrelationKey`/`Fingerprint` via
  `correlate.BuildKey`/`Fingerprint` para que o agrupamento de consenso funcione mesmo sem
  enriquecimento.

### 3.2 `internal/correlate` — serviço de identidade

Arquivos: `correlate.go` (enriquecimento) e `key.go` (chave determinística).

- `Correlator{Alias, Crosswalk}` — ambas dependências podem ser `nil` (degrada para id-as-is /
  unmapped).
- `Enrich` itera os findings: `TypeVuln` → `resolveVuln` (alias); `TypeMisconfig`/`TypeK8sPosture`/
  `TypeImgHardening` → `resolveControl` (crosswalk). Depois aplica `BuildKey` + `Fingerprint`.
- `BuildKey` é **pura e determinística**, com chave **por tipo** (não há chave universal):

| Tipo | Forma da `CorrelationKey` |
| --- | --- |
| `VULN` | `VULN\|<VULNID maiúsculo>\|<name@version do PURL>` |
| `MISCONFIG` | `MISCONFIG\|<basename do arquivo>\|<tipo do recurso>\|<controle>` |
| `K8S_POSTURE` | `K8S\|<ns/kind/name>\|<controle>` |
| `IMG_HARDENING` | `IMGH\|<controle>` |
| `SECRET` | `SECRET\|<path normalizado>\|<linha>\|<ruleId>` |
| outros | `OTHER\|<scanner>\|<title>` |

- Nota de granularidade cross-engine: a chave `MISCONFIG` usa **basename + tipo do recurso +
  controle** (engines discordam do caminho e da identidade do recurso); a chave `K8S_POSTURE`
  usa **objeto (ns/kind/name) + controle**, deliberadamente **sem o container**, porque kubescape
  reporta no nível do workload e polaris por container — incluir o container bloquearia o consenso
  entre engines (documentado em `key.go`).
- `Fingerprint(key) = sha256(key)` em hex — é a `partialFingerprints["quorum/v1"]` no SARIF.
- `controlKey` prefere o controle canônico resolvido; quando *unmapped*, usa
  `UNMAPPED:<scanner>:<ruleId>` para **nunca** fundir silenciosamente findings distintos.

### 3.3 `internal/consensus` — serviço de score

Arquivo: `consensus.go`. Expõe `Merge([]Finding) []MergedFinding`.

- Agrupa por `CorrelationKey` preservando ordem de primeira aparição.
- Para cada grupo calcula: `DetectedBy` (scanners distintos), `Severity` (máximo agregado),
  `DetectionCount`, `Unmapped` (qualquer membro), `Confidence`.
- **Fórmula de confiança** (DESIGN §9), pesos: contagem `0.35`, diversidade `0.25`,
  severidade `0.25`, autoritativa `0.15`.
  - contagem: `log(1+n)/log(5)` — retornos decrescentes.
  - diversidade: famílias de engine distintas (`scannerCategory`: **sca, iac, k8s, hardening,
    policy**); 1 família ≈ 0.33, 2 ≈ 0.66, 3+ = 1.0 — *dois engines diferentes valem mais que
    dois iguais*.
  - autoritativa: 1.0 se `Confirmed` ou se for CVE com CVSS > 0.
- Ordena por `(severidade, confidence, detectionCount, correlationKey)` descendente para saída
  estável e útil.

Mapa `scannerCategory` atual (12 scanners → 5 famílias):

| Família | Scanners |
| --- | --- |
| `sca` | trivy, grype |
| `iac` | checkov, kics, terrascan, tfsec, regula |
| `k8s` | kubescape, polaris, kube-score |
| `hardening` | dockle |
| `policy` | conftest |

### 3.4 `internal/alias` — serviço de resolução de identificadores

Arquivos: `resolver.go` (cadeia) e `osv.go` (cliente OSV.dev).

- `chainResolver` resolve um id de vuln para a forma canônica preferindo **CVE**, em 3 camadas:
  1. aliases já presentes no finding (`preferCVE`),
  2. cache local (`cache.Store`),
  3. arbitragem OSV.dev (`osvSource`).
- **Nunca retorna erro**: degrada graciosamente para o melhor id disponível em falha de rede.
- `--offline` passa `osv = nil`, desligando a camada 3 (usa só aliases locais + cache).
- `OSVClient` tem retry com backoff exponencial, timeout HTTP e classifica falhas como
  *retryable* (rede, 429, 5xx) ou não.

### 3.5 `internal/crosswalk` — serviço de mapeamento de controles

Arquivo: `crosswalk.go`. Carrega `*.yaml`/`*.yml` de um diretório e indexa
`"scanner|ruleID"` → `Resolution{Control, Category, CWE, Title}`.

- Diretório ausente **não é erro** (roda sem crosswalk customizado).
- `Resolve` retorna `ok=false` quando não há mapeamento — o chamador mantém o finding isolado e
  marca `Unmapped` ("never guess a match", DESIGN §6).
- O diretório default é `./crosswalk` com fallback automático para `/opt/quorum/crosswalk`
  (bundle da imagem Docker), via `resolveCrosswalkDir` em `scan.go`.
- **Consenso ativado além de SCA**: os mapeamentos são **derivados de output real** dos scanners
  (aplicando "false split > false merge"). O bundle inclui:
  - `crosswalk/aws.yaml`, `azure.yaml`, `gcp.yaml` — hub **AVD**; cobre S3/IAM/EBS/SG/RDS/KMS/
    CloudTrail/VPC-flow-logs (AWS), Storage/Key Vault (Azure), bucket/firewall/SQL (GCP).
  - `crosswalk/k8s.yaml` — hub **C-####** do kubescape; correlaciona kubescape × polaris ×
    kube-score em controles como privilege-escalation, privileged, non-root, limites de cpu/mem,
    probes, read-only-fs, linux-hardening, automount de service account, network-policy,
    host-network, host-PID/IPC, capabilities e secrets.
  - **tfsec** auto-correlaciona com **trivy** sem crosswalk: emite AVD nativo (extrai `AVD-<PROV>-<n>`
    do link e o grava em `CanonicalControl`). Ver `tfsec.go`.
  - **RBAC** segue *single-engine* (o RBAC do kubescape exige contexto de cluster; documentado
    como limitação, não fundido a outros engines).

### 3.6 `internal/filter` — serviço de pós-processamento/gating

Arquivo: `filter.go`. Aplica corte de severidade mínima e baseline antes de reportar/gate.

- `Baseline` casa por `Fingerprint` **OU** `CorrelationKey` (usuário pode copiar qualquer um do
  relatório); arquivo `.quorumignore` (default), `#` comenta, linhas em branco ignoradas.
- `LoadBaseline` distingue "ausente" (`ok=false`) de "presente porém vazio" — o controller
  exige existência apenas quando `--baseline` foi passado explicitamente.
- `Apply` retorna `Result{Kept, SuppressedBaseline, SuppressedSeverity}` — **sempre loga
  supressões** (um finding suprimido continua sendo um finding, DESIGN §14).

### 3.7 `internal/report` — serviço de serialização

Arquivos: `report.go` (despacho de formato), `sarif.go`, `json.go`, `xml.go`, `metrics.go`.

- `Write(w, res, format)` despacha para SARIF (primário), JSON ou XML.
- `ParseFormat` valida `--format`.
- SARIF carrega `partialFingerprints["quorum/v1"]` derivado do `Fingerprint`.
- **`WriteMetrics(w, res)`** (`metrics.go`) emite o resultado no **formato texto do Prometheus**,
  próprio para o *textfile collector* do node_exporter ou um Pushgateway — telemetria exportável
  para uma CLI sem processo de longa duração a ser raspado. Séries emitidas:
  `quorum_scan_duration_seconds`, `quorum_scanner_up{scanner,status}`,
  `quorum_scanner_findings{scanner}`, `quorum_scanner_duration_seconds{scanner}`,
  `quorum_findings_after_consensus`, `quorum_findings_total{severity}` e
  `quorum_multi_detected`. Acionada pela flag `--metrics <arquivo>` (ver §5.1).

---

## 4. Repositories (gateways de acesso a recursos externos)

No Quorum não há repositório de banco relacional. O papel de "repository" (abstração de acesso a
um recurso externo persistente ou de I/O) é desempenhado por três gateways:

| Gateway | Pacote | Recurso externo | Padrão |
| --- | --- | --- | --- |
| Adapters de scanner | `internal/adapter` | Processos CLI (12 scanners) | Interface + Registry + `exec.CommandContext` |
| Cache de aliases | `internal/cache` | Arquivo JSON em disco | KV store com flush atômico |
| Cliente OSV | `internal/alias/osv.go` | API HTTP OSV.dev | HTTP client com retry/backoff |

### 4.1 Adapters como gateways de scanners

O pacote `adapter` é o gateway para o "mundo externo" dos scanners. Cada adapter implementa a
interface `Adapter`:

```go
type Adapter interface {
    Name() string
    Version(ctx context.Context) (string, error)
    Supports(target Target) bool
    Capabilities() []Capability
    Run(ctx context.Context, target Target) ([]model.Finding, error)
}
```

- **Registry**: cada adapter chama `Register(&xxx{})` no seu `init()`; `Get`/`All`/`Names`
  expõem o registro. Nome duplicado dá `panic` (erro de programação).
- **Execução de processo**: `runCmd` roda o binário, **funde stderr no erro**, e trata
  *exit não-zero com stdout não vazio como sucesso* (vários scanners saem != 0 justamente por
  terem achado problemas). `toolVersion` faz a probe de versão e detecta binário ausente.
- **Normalização**: cada adapter tem um parser próprio (ex.: `trivy.parse`) que traduz o JSON
  nativo para `[]model.Finding`, usando `severity.FromLabel/FromCVSS/FromDockle` e `purl.Build`.
  Adapters **nunca** computam `CorrelationKey` — isso é centralizado no correlator.
- **Contract tests**: cada adapter tem teste de contrato contra fixtures em
  `internal/adapter/testdata` (ver `adapter_test.go`, `realdata_test.go`).

Adapters registrados (12): `trivy`, `grype` (família **sca**); `checkov`, `kics`, `terrascan`,
`tfsec`, `regula` (**iac** / MISCONFIG); `kubescape`, `polaris`, `kube-score` (**k8s** /
K8S_POSTURE); `dockle` (**hardening** / IMG_HARDENING); `conftest` (**policy** — policy-as-code).

Notas por adapter relevantes ao backend:

- **`conftest`** não tem regras embutidas: avalia **o SEU Rego** (em `./policy` por padrão, ou via
  `QUORUM_CONFTEST_ARGS="--policy <dir>"`). Sem políticas ele erra e o scanner é reportado como
  `error` — esperado, pois policy-as-code é *opt-in*.
- **`tfsec`** deriva o AVD do link e o grava em `CanonicalControl`, correlacionando com trivy sem
  crosswalk.
- **`kubescape`** escreve o relatório em arquivo temporário (`--output`) e trata exit não-zero com
  relatório válido como sucesso.

#### Helpers compartilhados do pacote (`adapter.go`)

| Helper | Papel |
| --- | --- |
| `maxOutputBytes()` / `capWriter` | Cap de DoS no stdout do scanner. `runCmd` bufferiza no `capWriter` (default `512 MiB`, `defaultMaxOutputBytes`, override por `QUORUM_MAX_OUTPUT_BYTES`); se estourar, aborta com erro em vez de OOM. O `capWriter` continua retornando `len(p)` para não travar o pipe do processo filho, marcando `over` e detectando o truncamento após o run. |
| `extraArgs(name)` / `splitArgs(s)` | Passthrough de argumentos por scanner via env `QUORUM_<NAME>_ARGS` (ex.: `QUORUM_CHECKOV_ARGS="--bc-api-key <key>"` destrava políticas Prisma Cloud/Bridgecrew; `QUORUM_CONFTEST_ARGS="--policy <dir>"`). `splitArgs` faz split shell-like (respeita aspas simples/duplas, sem expansão de variável). Valor é controlado pelo operador — mesmo nível de confiança das flags. Aplicado por **todos** os adapters. |
| `redactSecretText(s)` | Redação de segredos: mascara tokens longos (`[A-Za-z0-9+/=_-]{12,}`) preservando os 4 primeiros caracteres + `…REDACTED…`. Usado pelo `trivy` para carregar o contexto (linha) de um `SECRET` sem vazar o valor (`"matched (redacted): " + redactSecretText(s.Match)`). |
| `runCmd` / `toolVersion` | Execução de processo e version probe (descritos acima). |

### 4.2 Cache como repository

`internal/cache/store.go` é um KV `map[string]string` persistido em arquivo JSON — escolha
deliberada para dar idempotência/velocidade à resolução de aliases **sem trazer um banco CGO**.

- `Open(path)` carrega; arquivo ausente/corrompido vira cache vazio (nunca quebra um scan).
- `Put` escreve com **rename atômico** (`.tmp` → destino, perm `0600`) e cria diretórios pais sob
  demanda; erros de flush são **engolidos de propósito** (cache é otimização, não fonte de falha).
  O arquivo carrega um `schemaVersion` para invalidação de formato.
- Seguro para uso concorrente (`sync.RWMutex`) — relevante porque os adapters rodam em paralelo
  e compartilham o resolver.
- Caminho default: `~/.cache/quorum/aliases.json` (via `os.UserCacheDir`), configurável por `--cache`.

### 4.3 Cliente OSV como repository remoto

`internal/alias/osv.go` é o gateway HTTP para OSV.dev (`GET /v1/vulns/<id>`), o "árbitro de
última instância" da cadeia de aliases. O `id` é validado e passa por `url.PathEscape` antes da
requisição. Detalhes em §3.4.

---

## 5. Controllers (comandos cobra)

A camada de entrada (`cmd/quorum`) é o "controller" do Quorum: traduz argumentos/flags em
chamadas aos serviços, monta dependências e define exit codes.

| Arquivo | Papel |
| --- | --- |
| `main.go` | Entry point; executa o root, imprime erro e sai com **exit 2** em falha de uso/runtime |
| `root.go` | Define o comando raiz `quorum` (cobra) e o subcomando `list-scanners` |
| `scan.go` | Define o comando `scan`, valida/guarda o alvo, faz wiring de todas as dependências e roda o pipeline |

### 5.1 Comandos

- **`scan <target>`** (`ExactArgs(1)`): comando principal. Flags:
  `--type` (image|repo|k8s, inferido se omitido), `--scanners`, `--format/-f` (sarif|json|xml),
  `--output/-o`, `--fail-on`, `--min-severity`, `--baseline` (`.quorumignore`),
  `--crosswalk` (`./crosswalk` + fallback `/opt/quorum/crosswalk`), `--cache`,
  `--metrics <arquivo>` (escreve métricas Prometheus textfile), `--log-format` (`text`|`json`,
  formato do log de progresso em stderr), `--timeout` (default `5m`), `--offline`, `--quiet/-q`.
- **`list-scanners`**: lista adapters registrados e suas capacidades (`Capabilities().Type`).

Além das flags, o comportamento é ajustável por **variáveis de ambiente** (nível de confiança do
operador): `QUORUM_<NAME>_ARGS` (passthrough por scanner, §4.1), `QUORUM_MAX_OUTPUT_BYTES` (cap de
stdout, default 512 MiB), `QUORUM_MAX_TARGET_BYTES` (cap de tamanho de alvo em disco, default
20 GiB; `0` desativa).

### 5.2 Inferência e validação de alvo

- `validateTargetRef`: recusa alvo iniciando com `-` (evita *argument injection* num scanner
  downstream; oriente `./-name` para um caminho literal).
- `checkTargetSize`: para alvos `repo`/`k8s`, faz um walk que **para assim que** o cap
  (`QUORUM_MAX_TARGET_BYTES`, default 20 GiB) é cruzado; alvos `image` são pulados.
- `resolveTargetType`: se `--type` omitido, um caminho existente em disco → `repo`; senão →
  `image`. Aceita aliases (`fs`/`dir` → repo; `kubernetes`/`manifests` → k8s).

### 5.3 Exit codes (contrato de gating)

| Exit | Significado | Origem no código |
| --- | --- | --- |
| `0` | OK — nenhum finding atingiu `--fail-on` | retorno normal de `runScan` |
| `1` | Gate disparado — finding ≥ `--fail-on` | `os.Exit(1)` em `runScan` |
| `2` | Erro de uso/runtime | `os.Exit(2)` em `main.go` |

### 5.4 Saída de progresso, summary e artefatos

- O controller injeta um `Logf` que escreve em **stderr** (silenciável por `--quiet`) em dois
  formatos: `text` (prefixo `[quorum]`) ou `json` (linha `{ts,level,msg}`), conforme `--log-format`.
- Imprime um summary humano (status por scanner, contagem por severidade, multi-detectados, tempo)
  — sempre encerrando com *"0 findings is not proof of safety"*.
- `--output` é normalizado com `filepath.Clean` e gravado com perm **`0600`** (pode carregar
  detalhe sensível de findings). O arquivo de `--metrics` é gravado com **`0644`** (contagens não
  sensíveis, feitas para serem raspadas).

---

## 6. Middlewares — N/A (com equivalentes)

**N/A.** Não há cadeia de middleware HTTP nem framework de interceptação, pois não existe
servidor HTTP. Os papéis que middlewares cumpririam numa aplicação web são preenchidos por
mecanismos da CLI/runtime Go:

| Papel típico de middleware | Equivalente no Quorum |
| --- | --- |
| Autenticação/autorização | N/A — sem contas/usuários (ferramenta local de CI) |
| Logging de requisição | `Logf` injetado pelo controller (stderr, `text`/`json` via `--log-format`) |
| Timeout/cancelamento | `context.Context` propagado; `context.WithTimeout` por scanner e na probe |
| Tratamento de erro central | `runCmd`/`toolVersion` foldam stderr; `main.go` centraliza exit 2 |
| Recuperação de panic | Não há `recover` global; panics são erros de programação (ex.: registro duplicado) |
| Rate limiting | Parcial — backoff/retry no cliente OSV (`osv.go`) |
| Proteção contra abuso/DoS | `validateTargetRef` (argument injection), `checkTargetSize` e `capWriter` (caps de tamanho) |

---

## 7. Workers (concorrência do fan-out)

Os "workers" do Quorum são **goroutines efêmeras** criadas pelo orchestrator para o fan-out
paralelo de scanners. Não há pool de workers persistente nem fila de trabalho.

```mermaid
flowchart LR
    R[orchestrator.Run] -->|wg.Add por adapter| G1[goroutine: trivy]
    R --> G2[goroutine: grype]
    R --> G3[goroutine: checkov]
    R --> Gn[goroutine: ... até 12]
    G1 -->|mu.Lock| AGG[(slice all + Runs)]
    G2 --> AGG
    G3 --> AGG
    Gn --> AGG
    AGG -->|wg.Wait| ENR[Enrich -> Merge]
```

Mecânica (em `orchestrator.go`):

- Uma goroutine por adapter selecionado; `sync.WaitGroup` sincroniza o término.
- Resultados são agregados sob `sync.Mutex` (`res.Runs` e o slice `all`).
- Cada worker (`runOne`) faz: `Supports` → version probe com timeout (`ProbeTime`, 60s default)
  → `Run` com timeout (`PerScannerTime` = `--timeout`) → classifica status.
- O `context.Context` flui do controller; cada worker deriva sub-contextos com `WithTimeout` e
  cancela ao final (`cancelVer()` / `defer cancel`).
- Não há limite explícito de paralelismo (concorrência = número de adapters suportados, hoje ≤ 12).

Checklist de garantias de concorrência:

- [x] Acesso compartilhado protegido por mutex (`res.Runs`, `all`).
- [x] Cache de aliases seguro para concorrência (`cache.Store` com `RWMutex`).
- [x] Timeout por scanner e por probe isolados via `context`.
- [x] Resultados ordenados deterministicamente após o `wg.Wait` (`sort.Slice` em `Runs`).
- [x] Cap de stdout por scanner (`capWriter`) para não OOM sob output patológico.
- [ ] Limite configurável de paralelismo (não existe — ver Premissas / proposta futura).

---

## 8. Jobs / agendamento — N/A

**N/A.** Não há scheduler, cron interno, jobs em background nem tarefas recorrentes dentro do
processo. O Quorum é *one-shot*: um processo por invocação, que termina ao emitir o relatório.

O agendamento, quando desejado, é **externo** ao backend: GitHub Actions agenda/dispara a CLI
(via `action.yml` composite ou imagem `:full`/`:slim`). Pré-aquecimentos como o cache do banco do
grype acontecem em **build time** da imagem Docker, não como job de runtime.

> Proposta futura (claramente separada): um modo `--watch` ou integração com agendadores
> externos poderia ser adicionado sem alterar o núcleo, mas **não existe hoje**.

---

## 9. Cache

A única camada de cache é o **cache de aliases** (`internal/cache`), detalhado em §4.2.

| Aspecto | Valor |
| --- | --- |
| Backend | Arquivo JSON (`map[string]string` + `schemaVersion`) |
| Chave / valor | id de vuln → id canônico (CVE preferido) |
| Localização default | `~/.cache/quorum/aliases.json` (`os.UserCacheDir`) |
| Flag | `--cache <path>` |
| Escrita | Atômica (`.tmp` + `os.Rename`), perm `0600`, erros engolidos |
| Concorrência | `sync.RWMutex` |
| Invalidação | Sem TTL; `schemaVersion` invalida em mudança de formato (id canônico não muda) |
| Tolerância a falha | Arquivo ausente/corrompido → cache vazio, scan prossegue |

Não há cache de resultados de scan, cache HTTP do OSV além desse KV, nem cache em memória
distribuído. O pré-cache do banco do **grype** é um artefato da imagem `:full` (build time,
com `GRYPE_DB_VALIDATE_AGE=false` para não expirar), não um cache gerenciado pelo backend Go.

---

## 10. Fila / Mensageria — N/A

**N/A.** Não há broker (Kafka/RabbitMQ/SQS), nem fila interna de mensagens, nem comunicação
assíncrona entre processos. A justificativa técnica:

- O Quorum é um processo único, *stateless* e efêmero; toda a coordenação interna usa
  primitivas in-process do Go (goroutines + `WaitGroup` + `Mutex` + `context`).
- O modelo de execução é fan-out/fan-in síncrono dentro de uma única invocação — não há
  produtor/consumidor desacoplado nem necessidade de durabilidade de mensagem.
- A "mensageria" entre estágios é simplesmente a passagem de slices `[]model.Finding` em memória
  pela pipeline (orchestrator → correlate → consensus → filter → report).

Não há proposta de mensageria: introduzi-la contrariaria o princípio de ser uma CLI leve e
sem daemon ("No panel, no daemon" — `root.go`).

---

## 11. Responsabilidade de cada pacote `internal/*`

Tabela de referência rápida (uma linha por pacote), fiel ao código lido:

| Pacote | Papel no template | Responsabilidade única | Arquivos | Depende de |
| --- | --- | --- | --- | --- |
| `model` | Núcleo | Tipos canônicos `Finding`/`MergedFinding`, `Severity` (com `Rank`), `Resource`, `Location` | `model.go` | — (folha) |
| `severity` | Utilitário | Normalização de severidade (de label, CVSS, Dockle), `Max`, `AtLeast`, `Parse` | `severity.go` | model |
| `purl` | Utilitário | Build/extração de identidade de pacote (`name@version`) para a chave VULN | `purl.go` | — |
| `adapter` | Repository/Gateway | Interface `Adapter` + registry + `runCmd`/`toolVersion` + helpers (`capWriter`/`maxOutputBytes`, `extraArgs`/`splitArgs`, `redactSecretText`); um arquivo por scanner com parser | `adapter.go`, `trivy.go`, `grype.go`, `checkov.go`, `kics.go`, `dockle.go`, `kubescape.go`, `polaris.go`, `kubescore.go`, `terrascan.go`, `tfsec.go`, `regula.go`, `conftest.go` | model, severity, purl |
| `cache` | Repository (cache) | KV persistente em JSON com flush atômico (`0600`), `schemaVersion` e thread-safe | `store.go` | — |
| `alias` | Serviço + gateway | Cadeia de resolução de id (aliases→cache→OSV); cliente OSV HTTP (id validado + `PathEscape`) | `resolver.go`, `osv.go` | cache |
| `crosswalk` | Serviço | Mapeia `scanner\|ruleID` → controle canônico (YAML derivado de output real) | `crosswalk.go` | yaml.v3 |
| `correlate` | Serviço | Enriquecimento + `CorrelationKey`/`Fingerprint` determinísticos | `correlate.go`, `key.go` | alias, crosswalk, model, purl |
| `consensus` | Serviço | Agrupa por chave e calcula `Confidence`/`DetectionCount`; ordena; `scannerCategory` (5 famílias) | `consensus.go` | model, severity |
| `filter` | Serviço | Baseline (`.quorumignore`) + corte por `--min-severity` | `filter.go` | model, severity |
| `report` | Serviço | Serializa `Result` em SARIF/JSON/XML **+ métricas Prometheus** | `report.go`, `sarif.go`, `json.go`, `xml.go`, `metrics.go` | orchestrator |
| `orchestrator` | Aplicação | Fan-out paralelo, probe/timeout, status por scanner, orquestra pipeline | `orchestrator.go` | adapter, correlate, consensus, model |

E os pacotes de comando:

| Pacote | Papel | Responsabilidade |
| --- | --- | --- |
| `cmd/quorum` | Controller | `main.go` (entry/exit), `root.go` (cobra root + list-scanners), `scan.go` (comando scan + wiring + guardas de DoS + exit codes) |

---

## 12. Grafo de dependências (acíclico)

```mermaid
flowchart BT
    model
    severity --> model
    purl
    cache
    crosswalk
    alias --> cache
    correlate --> alias
    correlate --> crosswalk
    correlate --> model
    correlate --> purl
    consensus --> model
    consensus --> severity
    filter --> model
    filter --> severity
    adapter --> model
    adapter --> severity
    adapter --> purl
    orchestrator --> adapter
    orchestrator --> correlate
    orchestrator --> consensus
    orchestrator --> model
    report --> orchestrator
    report --> model
    cmdquorum["cmd/quorum"] --> orchestrator
    cmdquorum --> correlate
    cmdquorum --> alias
    cmdquorum --> cache
    cmdquorum --> crosswalk
    cmdquorum --> filter
    cmdquorum --> report
    cmdquorum --> severity
    cmdquorum --> model
    cmdquorum --> adapter
```

Características do grafo: **acíclico**, `model` é folha, e todo o domínio é testável sem rede
(o cliente OSV é injetado via interface `osvSource`, stubbável nos testes).

---

## 13. Checklist de extensão (acionável)

Adicionar um novo scanner:

- [ ] Criar `internal/adapter/<scanner>.go` implementando a interface `Adapter`.
- [ ] Chamar `Register(&<scanner>{})` em `init()`.
- [ ] Implementar `Version`, `Supports`, `Capabilities`, `Run` + parser para `model.Finding`.
- [ ] Usar `runCmd` (cap de output) e `extraArgs("<scanner>")` para o passthrough do operador.
- [ ] Mapear a família do engine em `consensus.scannerCategory` (sca/iac/k8s/hardening/policy).
- [ ] Adicionar fixtures em `internal/adapter/testdata` e o contract test.
- [ ] (Se IaC/k8s) acrescentar regras de crosswalk YAML derivadas do output real para os `ruleID`
      do scanner (ou emitir um `CanonicalControl` nativo, como o tfsec faz com AVD).

Adicionar um novo formato de relatório:

- [ ] Acrescentar `Format` em `report/report.go` e o `case` em `Write`/`ParseFormat`.
- [ ] Criar `report/<formato>.go` com a função `write<Formato>(w, res)`.
- [ ] Atualizar a ajuda da flag `--format` em `scan.go`.

---

## Premissas

1. **Versão de referência**: o documento descreve o código da árvore atual (**v0.7.4**).
   A constante `version` em `root.go` ainda é `"0.1.0"` como default de build (sobrescrita por
   `-ldflags "-X main.version=..."` no GoReleaser); a versão "real" do release vem do ldflag, não
   do código.
2. **"Backend" = pacotes Go**: interpretei "backend" como o conjunto `cmd/quorum` + `internal/*`,
   já que não existe servidor/serviço de longa duração. Itens de template orientados a web
   (Middlewares HTTP, Jobs/scheduler, Fila/Mensageria) foram tratados como **N/A** com
   justificativa, conforme as regras de escrita.
3. **Famílias de engine**: a tabela `scannerCategory` em `consensus.go` cobre os 12 adapters
   **hoje registrados**, agrupados em 5 famílias (sca, iac, k8s, hardening, policy). Diferente da
   v0.2.3, `polaris`/`kube-score`/`terrascan`/`tfsec`/`regula`/`conftest` já são scanners ativos,
   não apenas mapeamentos preparados.
4. **Limite de paralelismo**: assumi que a concorrência do fan-out é igual ao número de adapters
   suportados (≤ 12 hoje), pois não há limitador configurável no código.
5. **Detalhes de serialização SARIF/JSON/XML**: li `report.go`, `sarif.go`, `metrics.go` e o uso
   de `partialFingerprints["quorum/v1"]`; o detalhamento campo-a-campo do schema SARIF é deixado
   para [Modelo de dados](05-modelo-de-dados.md) para evitar duplicação.
6. **Pré-cache do grype**: assumi que o banco do grype na imagem `:full` é populado em build time
   (Dockerfile.full, com `GRYPE_DB_VALIDATE_AGE=false`), e portanto **não** é uma camada de cache
   gerenciada pelo backend Go.
7. **Diretório `./policy` do conftest**: o adapter `conftest` avalia Rego do operador em `./policy`
   (ou via `QUORUM_CONFTEST_ARGS="--policy <dir>"`). Sem políticas, o scanner é reportado como
   `error` por design (policy-as-code é *opt-in*); não há Rego versionado no repositório por padrão.
</content>
</invoke>
