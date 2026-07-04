# Testes

Esta seção descreve a estratégia de testes do **Quorum** (`quorum-sec-scan`, v0.7.4 — revisão 2026-07-04): o que já existe no código hoje (as-is), como executar, e o que está proposto como evolução. O Quorum é uma ferramenta **CLI/Docker** de *consensus security scanning* escrita em Go 1.26; portanto, partes clássicas de um plano de testes corporativo que pressupõem frontend web, banco de dados relacional ou API REST são declaradas **N/A** com justificativa técnica. O princípio de produto "*false split > false merge*" e o axioma operacional "*0 findings is not proof of safety*" guiam também as escolhas de teste: preferimos quebrar cedo (contract tests, `-race`, gates de consenso no E2E) a passar silenciosamente.

Documentos relacionados: [Arquitetura](04-arquitetura.md) · [CI/CD](11-devops.md) · [Supply chain](10-infraestrutura.md) · `DESIGN.md` (§5 contract tests, §6 matriz de correlação, §14 status de scanner).

---

## 1. Visão geral da pirâmide de testes

O Quorum concentra peso na base (unitários + contract tests determinísticos sobre fixtures) e mantém um topo enxuto, porém *real* (E2E com scanners de verdade). Não há camada de testes de UI porque não há UI. A base cresceu com o produto: os **12 scanners** (trivy, grype, checkov, kics, dockle, kubescape, polaris, kube-score, terrascan, tfsec, regula, conftest) têm cada um sua fixture e seu contract test, e o consenso agora é provado sobre dados reais tanto em SCA quanto em IaC e K8s (crosswalk AWS/Azure/GCP/k8s).

```mermaid
flowchart TB
    E2E["E2E real (e2e.yml)<br/>scanners reais → consenso cross-engine<br/>alpine:3.10 + examples/terraform"]
    INT["Integração / pipeline<br/>parse real → correlate → crosswalk → consensus<br/>(realdata_test.go, pipeline_test.go, crosswalk_test.go)"]
    UNIT["Unitários + Contract tests (12 adapters)<br/>adapters, orchestrator, alias, cache, consensus,<br/>crosswalk, filter, severity, purl, model, report, metrics, cmd"]

    UNIT --> INT --> E2E

    style UNIT fill:#dff0d8,stroke:#3c763d
    style INT fill:#fcf8e3,stroke:#8a6d3b
    style E2E fill:#d9edf7,stroke:#31708f
```

| Camada | Onde vive | Determinístico? | Roda em | Gate de PR |
|---|---|---|---|---|
| Unitário | `internal/**/<pkg>_test.go`, `cmd/quorum/scan_test.go` | Sim | `go test -race -covermode=atomic ./...` (ci.yml) | Sim |
| Contract (parsers, 12 adapters) | `internal/adapter/adapter_test.go` + `realdata_test.go` vs `internal/adapter/testdata/*.json` | Sim (fixtures versionadas) | `go test ./...` | Sim |
| Integração (pipeline + crosswalk) | `internal/adapter/realdata_test.go`, `internal/correlate/pipeline_test.go`, `internal/crosswalk/crosswalk_test.go` | Sim (fixtures + crosswalk real do repo) | `go test ./...` | Sim |
| **Evals da camada advisory** | `internal/evals/` (golden cases → cobertura de remediação, relevância de refs OWASP, taxa do verify-the-fix) | Sim (sem modelo — fakes + pack/corpus reais) | `go test ./...` | Sim |
| E2E (consenso real) | `.github/workflows/e2e.yml` | Não (rede/DBs externos) | GitHub Actions | Sim (push/PR/manual) |

---

## 2. Como executar localmente

Targets relevantes do `Makefile`:

```bash
make test      # go test ./...  → unitários + contract + integração
make vet       # go vet ./...
make all       # vet + test + build
make build     # binário em ./dist/quorum (CGO_ENABLED=0, -trimpath)
make run ARGS="scan <target> --type image --scanners trivy,grype"
```

Variações úteis (não embrulhadas em target, mas suportadas):

```bash
go test -race ./...                         # detector de corrida (igual ao CI)
go test ./internal/adapter/...              # os 12 contract tests dos adapters
go test -run TestMVPConsensus ./internal/correlate
go test -run TestShippedCrosswalkResolves ./internal/crosswalk   # trava a crosswalk do repo
go test -cover ./...                        # cobertura por pacote (resumo)
go test -race -covermode=atomic -coverprofile=coverage.out ./... && go tool cover -func=coverage.out
```

> O CI usa exatamente `go test -race -covermode=atomic -coverprofile=coverage.out ./...` (ver [CI/CD](11-devops.md)), então rodar com `-race` localmente reproduz o gate. O `make test` usa `go test ./...` (sem `-race`/cobertura); ambos são válidos, mas o CI é a referência.

---

## 3. Testes unitários (atual)

Cobrem a lógica pura e as regras de negócio, sem dependências externas (sem rede, sem binários de scanner — exceto os contract tests, que leem fixtures de disco).

| Pacote | Arquivo | O que verifica |
|---|---|---|
| `internal/severity` | `severity_test.go` | `FromCVSS` (faixas → severidade), `FromDockle` (FATAL/WARN/INFO), `Max`, `AtLeast`, `Parse`. |
| `internal/model` | `model_test.go` | Ordenação de rank de severidade (`TestSeverityRankOrdering`). |
| `internal/purl` | `purl_test.go` | `Build`, `NameVersion`, `Name` — normalização de Package URLs usada na chave de correlação SCA. |
| `internal/filter` | `filter_test.go` | `--min-severity` (`Apply`), baseline `.quorumignore` (match por fingerprint e por correlationKey), baseline ausente. |
| `internal/cache` | `store_test.go` | Put/Get/persistência em disco (cria diretório-pai, perm 0600), reabertura, segurança em `*Store` nil e modo in-memory (path vazio). |
| `internal/alias` | `alias_test.go` | Cliente OSV via `httptest` (aliases, erro 500, retry em 503, sem retry em 404, **rejeição de id malformado**), preferência por aliases locais (zero rede), cache após 1ª resolução, degradação graciosa em falha de rede. |
| `internal/orchestrator` | `orchestrator_test.go` | Fan-out e merge cross-scanner, status `ran`/`unavailable`/`error`, scanner desconhecido descartado **com warning**, probe-timeout (`ProbeTime`) marcando `unavailable`, `ScannerRun` serializando duração em ms. |
| `internal/consensus` | `consensus_test.go` | `Merge` agrupa por chave e conta **scanners distintos** (`TestMergeGroupsAndCountsDistinctScanners`); diversidade de engines eleva a confiança (`TestMergeDiversityRaisesConfidence`). |
| `internal/report` | `report_test.go` | SARIF (schema 2.1.0, `partialFingerprints`, `level`, `detectionCount`), JSON (`summary.totalFindings`/`multiDetected`), XML (`quorumReport`), `ParseFormat` (sarif/json/xml case-insensitive, rejeita `pdf`). |
| `internal/report` | `metrics_test.go` | `WriteMetrics` (flag `--metrics`, textfile Prometheus): `quorum_scan_duration_seconds`, `quorum_scanner_up{scanner,status}`, `quorum_scanner_findings`, `quorum_findings_after_consensus`, `quorum_findings_total{severity}`, `quorum_multi_detected`, e cabeçalhos `# TYPE`. |
| `internal/adapter` | `adapter_test.go` | Infra comum dos adapters: `splitArgs` (parsing de args com aspas), `capWriter`/`maxOutputBytes` (cap de DoS `QUORUM_MAX_OUTPUT_BYTES`), `redactSecretText` (redação de segredos tipo AKIA…), `extraArgs` (passthrough `QUORUM_<SCANNER>_ARGS`, ex.: `QUORUM_CHECKOV_ARGS`). |
| `cmd/quorum` | `scan_test.go` | `validateTargetRef` (recusa target iniciado por `-`, **argument injection**), `checkTargetSize` (cap `QUORUM_MAX_TARGET_BYTES`, imagens puladas), `emit` (output com `filepath.Clean`), `resolveCrosswalkDir` (flag/default/fallback `/opt/quorum/crosswalk`), `isDir`. |

Pontos de atenção (boas práticas já adotadas no código):

- **Tabelas de casos** (`TestFromCVSS`, `TestRealParse_Counts`, `TestSplitArgs`).
- **`t.TempDir()`** para isolamento de FS (cache, baseline, crosswalk, output).
- **`t.Setenv`** para exercitar knobs de ambiente (`QUORUM_MAX_OUTPUT_BYTES`, `QUORUM_MAX_TARGET_BYTES`, `QUORUM_*_ARGS`) sem vazar estado entre testes.
- **`httptest.NewServer`** para isolar a dependência de rede do OSV.dev — nenhum teste unitário fala com a internet real.
- **Subtests `t.Run`** com `t.Skipf`/`t.Skip` quando o ambiente não satisfaz a pré-condição (ex.: `bundledCrosswalkDir` só existe na imagem Docker).

---

## 4. Contract tests dos adapters (atual)

São o *guarda-formato*: parseiam saídas **reais e versionadas** de cada scanner e quebram **antes da produção** quando uma ferramenta muda seu JSON (`DESIGN §5`). Vivem em `internal/adapter/` e leem fixtures de `internal/adapter/testdata/`. Há **um contract test por scanner** — os 12 adapters (`trivy`, `grype`, `checkov`, `kics`, `dockle`, `kubescape`, `polaris`, `kube-score`, `terrascan`, `tfsec`, `regula`, `conftest`).

Fixtures presentes (`internal/adapter/testdata/`):

```
├── trivy_image.json          grype_image.json
├── sca_trivy_alpine.json     sca_grype_alpine.json
├── iac_trivy.json            iac_trivy_v071.json
├── iac_checkov.json          iac_kics.json
├── iac_tfsec.json            iac_terrascan.json
├── iac_regula.json           policy_conftest.json
├── k8s_polaris.json          k8s_kubescore.json
└── img_dockle_alpine.json
```

Garantias travadas pelos contract tests:

```mermaid
flowchart LR
    F["fixture JSON<br/>(saída real do scanner)"] --> P["adapter.parse()"]
    P --> C["model.Finding canônico"]
    C --> A{"asserções"}
    A --> A1["contagem de findings + FindingType"]
    A --> A2["VulnID / PURL / Severity / CVSS"]
    A --> A3["Confirmed (authoritative)"]
    A --> A4["CanonicalControl (AVD / CIS / C-####)"]
    A --> A5["Aliases (CVE/GHSA)"]
```

`TestRealParse_Counts` fixa as contagens exatas e o `FindingType` por fixture (invariantes `Scanner`/`Title` não vazios):

| Scanner | Fixture | Findings | Tipo |
|---|---|---:|---|
| trivy (IaC) | `iac_trivy.json` | 12 | MISCONFIG |
| checkov (IaC) | `iac_checkov.json` | 17 | MISCONFIG |
| kics (IaC) | `iac_kics.json` | 9 | MISCONFIG |
| trivy (SCA) | `sca_trivy_alpine.json` | 1 | VULN |
| grype (SCA) | `sca_grype_alpine.json` | 1 | VULN |
| polaris (K8s) | `k8s_polaris.json` | 3 | K8S_POSTURE |
| kube-score (K8s) | `k8s_kubescore.json` | 2 | K8S_POSTURE |
| tfsec (IaC) | `iac_tfsec.json` | 2 | MISCONFIG |
| terrascan (IaC) | `iac_terrascan.json` | 2 | MISCONFIG |
| regula (IaC) | `iac_regula.json` | 2 | MISCONFIG |
| conftest (policy) | `policy_conftest.json` | 2 | MISCONFIG |

Casos notáveis (e por que existem):

- `TestTrivyParse` / `TestGrypeParse`: mapeamento de campos canônicos (PURL, severidade, CVSS, `Confirmed`), Trivy passando AVD adiante (`AVD-AWS-0086`), e fallback de versão do Grype para o `descriptor`.
- `TestTrivyV071AVDPrefix`: trava a **correção de drift** — Trivy ≥ ~0.60 largou o campo `AVDID` e emite ids "AWS-0086" sem prefixo; o adapter restaura `AVD-AWS-0086` (fixture `iac_trivy_v071.json`, 9 findings, todos `AVD-AWS-0…`) para casar com o crosswalk.
- `TestTfsecDerivesAVD`: findings do tfsec que carregam um link AVD recebem `CanonicalControl` = aquele id (`AVD-AWS-0089`), permitindo correlação **direta** com o Trivy (que fala AVD nativo); findings sem link AVD ficam com `CanonicalControl` vazio.
- `TestDockleParse`: linhas PASS/SKIP/IGNORE são descartadas; FATAL/WARN/INFO viram findings `ImgHardening`; códigos `CIS-DI-*` já canônicos; mapeamento WARN→MEDIUM, INFO→LOW (fixture `alpine:3.10`, 3 findings).

> **Manutenção:** ao subir a versão suportada de um scanner, capture uma nova fixture (rodando o scanner via imagem/binário oficial contra `examples/terraform`, `examples/k8s` ou `alpine:3.10`), adicione-a a `testdata/` e fixe a contagem esperada em `TestRealParse_Counts` — exatamente o padrão de `iac_trivy_v071.json`.

---

## 5. Testes de integração / pipeline e consenso (atual)

Diferem dos unitários por exercitar o **caminho real end-to-end de dados** (sem rede): `parse → correlate.Enrich → crosswalk → consensus.Merge`, usando o crosswalk **real do repositório** (`../../crosswalk`: `aws.yaml`, `azure.yaml`, `gcp.yaml`, `k8s.yaml`). São a **prova determinística de que o consenso acontece sobre dados reais**.

### 5.1 Pipeline SCA e regras de merge (`correlate/pipeline_test.go`)

| Teste | Invariante de produto |
|---|---|
| `TestMVPConsensus` | Trivy(CVE) + Grype(GHSA) → após resolução de alias, **1 finding**, `detectionCount=2`, `confidence∈(0,1]`, severidade CRITICAL. Critério "done" do MVP. |
| `TestUnmappedNeverMerges` | Misconfigs sem controle canônico resolvido são marcados `Unmapped` e **não** se fundem (`false split > false merge`). |
| `TestCrosswalkMerges` | Com regra de crosswalk mapeando Checkov + Trivy ao mesmo `AVD-AWS-0091`, eles se fundem (`detectionCount=2`). Exercita o **loader YAML real** via `crosswalk.Load`. |

### 5.2 Consenso sobre dados reais (`adapter/realdata_test.go`)

Parseiam saídas reais e dirigem pelo pipeline + crosswalk + consenso. Cobrem SCA, IaC e as três famílias novas de correlação (IaC multi-engine, K8s, terrascan↔trivy).

| Teste | Invariante de produto |
|---|---|
| `TestRealSCAConsensus` | Trivy+Grype concordam em `CVE-2021-36159` (apk-tools) → 1 finding, `detectionCount=2`, severidade CRITICAL. |
| `TestRealIaCConsensus` | Trivy+Checkov+KICS sobre o mesmo Terraform: consenso **3-way** em `AVD-AWS-0090/0089/0092/0057`; **2-way** em `AVD-AWS-0132` (só Trivy+Checkov cobrem). |
| `TestK8sCrosswalkConsensus` | Kubescape (`C-0016`, workload-level) + Polaris (`privilegeEscalationAllowed`, container-level) para o mesmo conceito → fundem via crosswalk k8s + chave object-level, `detectionCount=2`. |
| `TestK8sThreeWayConsensus` | Kubescape (`C-0057`) + Polaris (`runAsPrivileged`) + kube-score (`container-security-context-privileged`) — "privileged container" → `detectionCount=3`. |
| `TestTerrascanCrosswalkConsensus` | terrascan `AC_AWS_0210` (public ACL) faz crosswalk para `AVD-AWS-0092` e funde com o AVD nativo do Trivy no mesmo bucket S3 → `detectionCount=2`. Trava o mapeamento terrascan→AVD. |

> **Por que o hub é AVD (nuvem) e C-#### (k8s):** o crosswalk é DERIVADO de output real e escolhe o hub que minimiza *false merge*. tfsec e trivy já emitem AVD e auto-correlacionam; kubescape ancora as regras k8s em `C-####`, e polaris/kube-score convergem para ele. RBAC segue *single-engine* (kubescape RBAC exige contexto de cluster) — documentado, não testado em consenso.

### 5.3 Carga e resolução do crosswalk (`crosswalk/crosswalk_test.go`)

O pacote `internal/crosswalk` agora tem testes dedicados que exercitam o loader e travam os **dados do repositório**:

| Teste | O que garante |
|---|---|
| `TestLoadAndResolve` | Loader de documento *lista*; arquivos não-`.yaml` ignorados; scanner case-insensitive, rule id verbatim; regra desconhecida **não** resolve (nunca "adivinha"). |
| `TestLoadVersionedDocument` | Loader do documento versionado (`schemaVersion: 1` + `controls:`). |
| `TestShippedCrosswalkResolves` | Carrega a crosswalk real (`../../crosswalk`) e checa **16 mapeamentos multi-cloud representativos** — AWS (RDS/KMS/CloudTrail/VPC flow logs), Azure (secure transfer, min TLS, Key Vault purge protection), GCP (uniform access, RDP, Cloud SQL SSL) e k8s (privileged, host network, host PID/IPC, secrets). Um edit ruim na crosswalk quebra o teste. |
| `TestLoadMissingDirIsEmptyNotError` | Diretório ausente → crosswalk vazio, sem erro (degradação graciosa). |

Esses testes, somados ao E2E (§6), fecham o ciclo: consenso provado de forma **determinística** (fixtures + crosswalk do repo) e de forma **não determinística** com binários ao vivo.

---

## 6. Testes E2E (atual)

`.github/workflows/e2e.yml` — "*End-to-end proof that consensus actually happens with REAL scanners (not fixtures)*". Dispara em `push` para `main`, em `pull_request` e em `workflow_dispatch`.

Fluxo:

```mermaid
flowchart TB
    B["Build quorum (go build)"] --> I["Instala scanners reais<br/>trivy 0.71.2, grype 0.114.0, checkov (pipx)"]
    I --> V["Verifica versões + grype db update + docker pull alpine:3.10 + quorum list-scanners"]
    V --> IAC["IaC: quorum scan examples/terraform<br/>--scanners trivy,checkov --offline"]
    V --> SCA["SCA: quorum scan alpine:3.10<br/>--scanners trivy,grype --offline"]
    IAC --> GI{"summary.multiDetected >= 1 ?"}
    SCA --> GS{"summary.multiDetected >= 1 ?"}
    GI -- não --> FAIL["::error:: sem consenso IaC → falha"]
    GS -- não --> FAIL2["::error:: sem consenso SCA → falha"]
    GI -- sim --> OK
    GS -- sim --> OK["upload iac.json + sca.json"]
```

Características-chave:

- **Gate de consenso explícito:** o job falha se `jq '.summary.multiDetected'` for `< 1` em qualquer cenário — ou seja, falha se nenhum finding for corroborado por dois engines. Protege contra regressões silenciosas na correlação.
- **Mesma imagem local nos dois scanners** (`docker pull alpine:3.10`) para garantir que Trivy e Grype resolvam o mesmo artefato.
- **`grype db update`** roda cedo para falhar caso o DB de vulnerabilidades não possa ser obtido.
- **`--offline`** desliga o OSV.dev nos cenários (a resolução depende de aliases locais), reduzindo flakiness de rede.
- Relatórios `iac.json`/`sca.json` são publicados como artefatos (`if: always()`).

> **Escopo do E2E vs. fixtures:** o E2E ao vivo exercita 3 engines (trivy+checkov em IaC, trivy+grype em SCA) — os demais 9 scanners e os cenários K8s/multi-cloud são cobertos de forma **determinística** pelos contract/consensus tests (§4–§5). Isso mantém o E2E rápido e estável enquanto os fixtures garantem largura de cobertura.

> **N/A — DAST de aplicação:** não há servidor/endpoint para atacar; o "E2E" aqui é de pipeline de scanning, não de aplicação web.

---

## 7. Testes de carga, stress e chaos (propostos)

Não existem hoje. Por ser CLI batch (sem servidor de longa duração), as métricas relevantes são **throughput de scan** e **degradação sob recurso escasso**, não RPS.

### 7.1 Carga (proposta)
- **Objetivo:** medir tempo total e uso de memória ao escanear targets grandes (monorepos, imagens com muitos pacotes) com o pool completo de **12 scanners** em fan-out.
- **Como:** matriz de targets sintéticos crescentes + medição de `--timeout`, picos de RSS e tempo de parede; assertar regressão contra baseline. Já há guarda-corpos de DoS no código (`QUORUM_MAX_OUTPUT_BYTES`=512MiB, `QUORUM_MAX_TARGET_BYTES`=20GiB) para exercitar nos extremos.
- **Ferramenta sugerida:** `hyperfine` para wall-clock, `/usr/bin/time -v` para RSS, mais um harness Go opcional (`go test -bench`) para o pipeline `correlate/consensus`.

### 7.2 Stress (proposta)
- **Objetivo:** comportamento quando um scanner é morto por OOM ou estoura `--timeout`/`ProbeTime`. O orchestrator já distingue `timeout`/`killed(OOM)`/`unavailable`; um teste de stress confirmaria isso ao vivo.
- **Como:** rodar em container com `--memory` baixo e targets pesados; asserir que o status por scanner é reportado corretamente (e exportado via `--metrics`, gauge `quorum_scanner_up{status}`) e que o relatório nunca afirma "0 findings = safe".

### 7.3 Chaos (proposta)
- **Objetivo:** robustez a dependências instáveis: OSV.dev intermitente/lento, registry inacessível, DB do Grype ausente, fixture/crosswalk corrompido.
- **Como:** injeção de falha (proxy que devolve 5xx/latência para OSV, bloqueio de rede, crosswalk inválido) e verificação da **degradação graciosa** (já coberta unitariamente em `alias_test.go` e `crosswalk_test.go`, faltando o equivalente E2E).
- **Ferramenta sugerida:** `toxiproxy` para a rede; jobs dedicados de "chaos" no Actions.

---

## 8. Testes de segurança (SAST/DAST/IAST/SCA/Container/IaC)

O Quorum faz **dogfooding**: ele é uma ferramenta de segurança, então usa a si mesmo (e seus próprios scanners OSS) para cobrir partes desta matriz. Os exemplos de `examples/terraform`, `examples/k8s` e `examples/ci` servem tanto de fixture quanto de alvo de dogfooding.

| Disciplina | Status | Como hoje / proposta | Ferramenta |
|---|---|---|---|
| **SCA** (dependências) | Parcial via dogfooding | E2E escaneia `alpine:3.10` com trivy+grype; propor `quorum scan .` sobre o próprio repo Go + `govulncheck` no CI | Trivy, Grype, (propor) `govulncheck` |
| **IaC scan** | Atual via dogfooding | E2E escaneia `examples/terraform` com trivy+checkov (consenso); tfsec/terrascan/regula/kics cobertos nos contract/consensus tests | Trivy, Checkov, KICS, tfsec, terrascan, regula |
| **K8s posture** | Atual (fixtures) | Consenso kubescape×polaris×kube-score via crosswalk k8s (`realdata_test.go`); propor dogfooding sobre `examples/k8s` no E2E | kubescape, polaris, kube-score |
| **Policy-as-code** | Atual (fixture) | conftest roda o Rego do usuário (`./policy`); contract test em `policy_conftest.json` | conftest (OPA/Rego) |
| **Container scan** | Atual via dogfooding | E2E sobre `alpine:3.10`; propor escanear as próprias imagens `:full`/`:slim` no `release.yml` | Trivy, Grype, Dockle |
| **SAST** | Proposto | `go vet` já roda no CI; propor `golangci-lint` + `gosec` + CodeQL (Go) | `golangci-lint`, `gosec`, CodeQL |
| **DAST** | **N/A** | Não há superfície de runtime (sem API/servidor/web) para atacar dinamicamente | — |
| **IAST** | **N/A** | IAST requer instrumentação de app em execução servindo requisições; modelo CLI batch não se aplica | — |
| **Supply chain / provenance** | Atual (endurecido) | Imagens e binários assinados keyless (cosign OIDC, com retry) + atestação SLSA build-provenance **e SBOM SPDX atestada** (`actions/attest-sbom`) por imagem e por binário (GoReleaser/syft), bases pinadas por `sha256`, scanners bundled verificados por checksum. GitHub Action composite cosign-verifica a `:full` e auto-monta `/var/run/docker.sock`; tag móvel `v0` avançada por `tag-major.yml` a cada release semver | cosign, `actions/attest-build-provenance`, `actions/attest-sbom`, GoReleaser/syft, `gh attestation` |
| **Secret scanning** | Parcial | O código já **redige segredos** em findings (`redactSecretText`, testado); não há varredura de segredos própria no repo — propor `gitleaks` no CI | (interno) + (propor) `gitleaks` |

> **Dogfooding como teste de segurança:** rodar `quorum scan` contra os próprios artefatos do projeto (repo, Terraform/K8s de exemplo, imagens publicadas) é simultaneamente um teste funcional e a varredura de segurança IaC/K8s/Container/SCA do próprio Quorum.

Checklist de hardening do CI de segurança (proposta):

- [ ] Adicionar `golangci-lint` + `gosec` ao `ci.yml`.
- [ ] Habilitar CodeQL (Go) em workflow dedicado.
- [ ] Job que roda `quorum scan .` (dogfooding SCA/IaC) com `--fail-on high`.
- [ ] Escanear as imagens `:full`/`:slim` recém-construídas no `release.yml` antes do push.
- [ ] `govulncheck ./...` como gate.
- [ ] `gitleaks` para segredos no histórico do repo.

---

## 9. Testes de API / CLI

**N/A — API REST/HTTP:** o Quorum não expõe API HTTP, então não há testes de contrato de API, OpenAPI ou fuzzing de endpoint.

**CLI (a "API" real do produto):** parcialmente coberto e com lacunas claras.

| Aspecto da CLI | Status | Onde |
|---|---|---|
| Validação de target (recusa `-…`, argument injection) | Atual | `cmd/quorum/scan_test.go` (`validateTargetRef`) |
| Cap de tamanho de target (`QUORUM_MAX_TARGET_BYTES`) | Atual | `cmd/quorum/scan_test.go` (`checkTargetSize`) |
| `--output` com `filepath.Clean` (path traversal) | Atual | `cmd/quorum/scan_test.go` (`emit`) |
| Resolução de `--crosswalk` (flag/default/fallback) | Atual | `cmd/quorum/scan_test.go` (`resolveCrosswalkDir`) |
| Passthrough por scanner (`QUORUM_<SCANNER>_ARGS`) | Atual | `internal/adapter/adapter_test.go` (`extraArgs`, `splitArgs`) |
| `--metrics` (textfile Prometheus) | Atual | `internal/report/metrics_test.go` (`WriteMetrics`) |
| `list-scanners` (smoke) | Atual | `ci.yml` (Smoke) e `e2e.yml` (Verify) |
| `scan` real ponta-a-ponta (`--scanners/--format/--output/--offline`) | Atual (E2E) | `e2e.yml` |
| `--log-format text\|json`, `--quiet`, `--baseline`, `--cache` | **Lacuna** | propor cobertura dedicada |
| Parsing/validação de flags (`--type`, `--format`, `--fail-on`, `--min-severity`, `--timeout`) | **Lacuna** | propor testes de tabela em `cmd/quorum` |
| **Exit codes** (0 ok / 1 gate `--fail-on` / 2 erro de uso/runtime) | **Lacuna** | propor testes E2E asserindo `$?` por cenário |

Proposta de teste de exit codes (acionável no E2E):

```bash
# 0 = nenhum finding atingiu --fail-on
quorum scan examples/terraform --type repo --min-severity critical --fail-on critical; test $? -eq 0
# 1 = gate disparou
quorum scan alpine:3.10 --type image --fail-on low; test $? -eq 1
# 2 = uso inválido
quorum scan; test $? -eq 2
```

---

## 10. Performance

Não há benchmarks no código hoje. Pontos quentes candidatos a `testing.B`:

- `consensus.Merge` e `correlate.Enrich` (agrupamento por `correlationKey`, hashing de fingerprint) sobre conjuntos grandes de findings vindos de até 12 scanners.
- `crosswalk.Resolve` sobre a tabela combinada AWS/Azure/GCP/k8s.
- Geração de relatório SARIF/JSON/XML e escrita de métricas em volumes altos.
- Fan-out do orchestrator (overhead de goroutines/timeouts) com o pool completo.

Proposta:

```bash
go test -bench=. -benchmem ./internal/consensus/... ./internal/correlate/... ./internal/crosswalk/... ./internal/report/...
```

Métricas-alvo a estabelecer como baseline: tempo do pipeline de merge para N findings (ex.: 1k, 10k), alocações/op, e wall-clock de um scan completo `:full` (12 scanners) contra um target de referência.

---

## 11. Cobertura

### 11.1 Como é medida (atual)
A cobertura **agora é coletada no CI** (`ci.yml`): o passo de teste roda `go test -race -covermode=atomic -coverprofile=coverage.out ./...`, um passo "Coverage summary" imprime o total (`go tool cover -func` → última linha) no `$GITHUB_STEP_SUMMARY`, e o `coverage.out` é publicado como artefato (`actions/upload-artifact`). Localmente:

```bash
go test -covermode=atomic -coverprofile=coverage.out ./...
go tool cover -func=coverage.out          # resumo por função + total
go tool cover -html=coverage.out -o cover.html
go test -covermode=atomic -coverpkg=./... ./...   # cobertura cruzada entre pacotes
```

### 11.2 Estado de fato por pacote

Todos os pacotes de produto têm agora `_test.go` dedicado — os buracos de cobertura direta anteriores (`consensus`, `crosswalk`, `purl`, `model`) foram fechados.

| Pacote | Tem `_test.go`? |
|---|---|
| `internal/adapter` | Sim (contract dos 12 + realdata + infra) |
| `internal/orchestrator` | Sim |
| `internal/correlate` (pipeline) | Sim |
| `internal/consensus` | Sim (`consensus_test.go`) |
| `internal/crosswalk` | Sim (`crosswalk_test.go`) |
| `internal/alias` | Sim |
| `internal/cache` | Sim |
| `internal/filter` | Sim |
| `internal/severity` | Sim |
| `internal/purl` | Sim (`purl_test.go`) |
| `internal/model` | Sim (`model_test.go`) |
| `internal/report` | Sim (`report_test.go` + `metrics_test.go`) |
| `cmd/quorum` | Sim (target/size/output/crosswalk) |

### 11.3 Metas (propostas)
- **Meta global:** ≥ 80% de cobertura de linhas (`-coverpkg=./...`).
- **Componentes críticos** (`correlate`, `consensus`, `crosswalk`, `severity`, `report`): ≥ 90% — são o núcleo do produto.
- **Gate de não-regressão:** a coleta já existe; falta adicionar um *threshold* (falhar o CI se a cobertura total cair abaixo do baseline).

Checklist de cobertura:

- [x] Coletar `-coverprofile` no `ci.yml` e publicar artefato (`coverage.out`).
- [x] Imprimir o total no summary do job.
- [ ] Definir threshold mínimo global e por pacote crítico (gate de não-regressão).
- [ ] Publicar tendência histórica de cobertura (badge/serviço externo).

---

## 12. Matriz mestre: tipo → status → ferramenta

| Tipo de teste | Status | Onde / como | Ferramenta |
|---|---|---|---|
| Unitário | **Atual** | `internal/**/*_test.go`, `cmd/quorum/scan_test.go` | `go test -race -covermode=atomic` |
| Contract (formato de scanner, 12 adapters) | **Atual** | `internal/adapter/*_test.go` + `testdata/*.json` | `go test`, fixtures versionadas |
| Integração (pipeline) | **Atual** | `realdata_test.go`, `pipeline_test.go` | `go test` |
| Consenso / crosswalk (AWS/Azure/GCP/k8s) | **Atual** | `realdata_test.go`, `crosswalk_test.go` (crosswalk real) | `go test` |
| E2E (consenso real) | **Atual** | `.github/workflows/e2e.yml` | trivy, grype, checkov, `jq`, Actions |
| Smoke (CLI) | **Atual** | `ci.yml` / `e2e.yml` (`list-scanners`) | binário compilado |
| Race detection | **Atual** | `ci.yml` (`go test -race`) | Go race detector |
| Estático (vet) | **Atual** | `ci.yml` (`go vet`) | `go vet` |
| Cobertura | **Atual** | coletada no `ci.yml` (summary + artefato); threshold §11.3 proposto | `go tool cover` |
| Métricas (Prometheus) | **Atual** | `internal/report/metrics_test.go` (`--metrics`) | `go test` |
| Performance / Benchmark | **Proposto** | `consensus`/`correlate`/`crosswalk`/`report` | `go test -bench`, `hyperfine` |
| Carga | **Proposto** | targets grandes, fan-out 12 scanners | `hyperfine`, `time -v` |
| Stress (OOM/timeout) | **Proposto** | container com `--memory` baixo | Docker limits |
| Chaos (deps instáveis) | **Proposto** | OSV 5xx/latência, registry off | `toxiproxy` |
| SAST | **Proposto** | lint/sec estático do código Go | `golangci-lint`, `gosec`, CodeQL |
| SCA | **Parcial / dogfooding** | E2E `alpine:3.10`; propor self-scan + `govulncheck` | Trivy, Grype, `govulncheck` |
| IaC scan | **Atual / dogfooding** | E2E `examples/terraform`; fixtures dos 6 engines IaC | Trivy, Checkov, KICS, tfsec, terrascan, regula |
| K8s posture | **Atual / fixtures** | consenso 2/3-way `realdata_test.go` | kubescape, polaris, kube-score |
| Policy-as-code | **Atual / fixture** | contract test `policy_conftest.json` | conftest (Rego) |
| Container scan | **Atual / dogfooding** | E2E `alpine:3.10`; propor self-scan das imagens | Trivy, Grype, Dockle |
| DAST | **N/A** | sem superfície de runtime | — |
| IAST | **N/A** | sem app instrumentável em execução | — |
| API REST testing | **N/A** | sem API HTTP | — |
| Supply chain / provenance | **Atual** | atestação SLSA + SBOM SPDX re-verificada; Action cosign-verifica `:full`; checksums de scanners | cosign, SLSA/SBOM attest, `gh attestation` |
| Secret scanning | **Parcial** | redação interna testada; varredura de repo proposta | (interno), (propor) `gitleaks` |
| Exit codes (CLI) | **Proposto** | assertar `$?` por cenário no E2E | shell + Actions |

---

## 13. Backlog priorizado de testes (acionável)

- [ ] **P0** — Definir *threshold* de cobertura no `ci.yml` (gate de não-regressão sobre o `coverage.out` já coletado, §11).
- [ ] **P0** — Testes de **exit codes** (0/1/2) no E2E, cobrindo `--fail-on` (§9).
- [ ] **P1** — SAST no CI: `golangci-lint` + `gosec` + CodeQL (§8).
- [ ] **P1** — Dogfooding no CI: `quorum scan .` e self-scan das imagens publicadas; incluir `examples/k8s` (§8).
- [ ] **P1** — `govulncheck ./...` como gate (§8).
- [ ] **P2** — Cobrir parsing de flags (`--type/--format/--fail-on/--min-severity/--timeout`) e `--log-format` em `cmd/quorum` (§9).
- [ ] **P2** — Benchmarks de `consensus`/`correlate`/`crosswalk`/`report` (§10).
- [ ] **P3** — Chaos de rede para OSV.dev via `toxiproxy` (§7.3).
- [ ] **P3** — Stress de OOM/timeout em container com memória limitada (§7.2).

---

## Premissas

- **As-is verificado em código:** as afirmações de "Atual" foram conferidas lendo `Makefile`, `.github/workflows/ci.yml`, `.github/workflows/e2e.yml`, e os `*_test.go` de `internal/adapter` (`adapter_test.go`, `realdata_test.go`), `internal/correlate/pipeline_test.go`, `internal/crosswalk/crosswalk_test.go`, `internal/report/metrics_test.go` e `cmd/quorum/scan_test.go`. "Proposto" indica explicitamente o que **não** existe hoje.
- **Versão do produto:** v0.7.4 (revisão 2026-07-04); Go 1.26 (conforme `go.mod` e os workflows que fixam `go-version: "1.26"`).
- **12 scanners** com contract test e fixture cada: trivy, grype, checkov, kics, dockle, kubescape, polaris, kube-score, terrascan, tfsec, regula, conftest.
- **`-race` + cobertura no CI:** o `ci.yml` usa `go test -race -covermode=atomic -coverprofile=coverage.out ./...`; o `Makefile test` usa `go test ./...` (sem `-race`/cobertura). Ambos são válidos; o CI é a referência.
- **Cobertura é coletada hoje** (summary + artefato `coverage.out`); o que **não** existe ainda é um *threshold*/gate de não-regressão e as metas numéricas (80%/90%), que permanecem propostas.
- **E2E não é determinístico:** depende de releases de scanners (trivy 0.71.2, grype 0.114.0, checkov via pipx), do DB do Grype e da imagem `alpine:3.10`; mudanças upstream podem afetar contagens. Por isso os gates do E2E checam apenas `multiDetected >= 1`, não contagens exatas (essas ficam nos contract tests determinísticos). O E2E ao vivo cobre 3 engines; os demais e os cenários K8s/multi-cloud são cobertos por fixtures.
- **DAST/IAST/API REST/web/DB relacional/IA = N/A** porque o Quorum é CLI/Docker batch, sem servidor, API HTTP, frontend, banco relacional, autenticação ou componente de IA/LLM.
- **Dogfooding** assume que `examples/terraform`, `examples/k8s` e `examples/ci` permanecem como alvos válidos de scan no repositório; conftest assume um bundle Rego em `./policy` fornecido pelo usuário.

---

## Lacunas conhecidas (gaps)

- Não foi inspecionado o conteúdo de cada fixture JSON individualmente além do que os testes asseguram; contagens citadas vêm das asserções (`TestRealParse_Counts` e os testes de consenso).
- Números reais de cobertura (percentuais) não são citados neste documento — o valor total aparece no summary do job de CI a cada execução, mas não há baseline fixo versionado.
- Os cenários K8s de consenso (`TestK8sCrosswalkConsensus`, `TestK8sThreeWayConsensus`, `TestTerrascanCrosswalkConsensus`) usam findings construídos em código (não fixtures de arquivo) para os engines não-parseados naquele caso; a captura real por scanner K8s vive nas fixtures `k8s_polaris.json`/`k8s_kubescore.json` de `TestRealParse_Counts`.
- RBAC (kubescape) segue *single-engine* por exigir contexto de cluster; não há teste de consenso para essa família — é uma decisão de arquitetura documentada, não uma lacuna de teste.
