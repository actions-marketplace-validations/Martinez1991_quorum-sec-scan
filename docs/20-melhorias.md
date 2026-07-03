# Melhorias e Recomendações

Este documento reúne sugestões de evolução do **Quorum** (`quorum-sec-scan`, v0.7.4),
priorizadas por eixo (Arquitetura, Segurança, UX, Performance, Custos, Escalabilidade,
Qualidade, DevOps e Automação). Todas as recomendações estão **ancoradas no código real**
do repositório (arquivos e funções citados explicitamente), seguindo o princípio do produto
de que *"false split > false merge"* e *"0 findings is not proof of safety"*. Cada item traz
**status → problema → recomendação → esforço → impacto**, e o documento termina com uma tabela
priorizada por impacto × esforço, um roadmap sugerido e uma seção de premissas.

> Revisão: **2026-07-04** · versão do produto **v0.7.4** (documento originalmente escrito
> na v0.2.3 e agora atualizado). Entre as duas versões o *pool* cresceu de **6 para 12
> scanners** (trivy, grype, checkov, kics, dockle, kubescape, polaris, kube-score, terrascan,
> tfsec, regula, conftest — adapters em `internal/adapter/`), o consenso passou a valer
> **além do SCA** (crosswalk multi-cloud + k8s) e boa parte das recomendações abaixo **foi
> implementada**. Os itens implementados são mantidos por rastreabilidade, com o marcador
> **[IMPLEMENTADO v0.7.4]**; itens parciais levam **[PARCIAL]** e os pendentes **[ABERTO]**.

> Escopo: Quorum é uma ferramenta **CLI/Docker** de *consensus security scanning*. Itens que
> tocariam em frontend web, banco relacional, API REST de runtime ou IA/LLM são marcados como
> **N/A** com justificativa, e qualquer ideia nessa direção aparece como **Proposta futura**
> claramente separada. Veja [DESIGN.md](https://github.com/Martinez1991/quorum-sec-scan/blob/main/DESIGN.md) e o [README](https://github.com/Martinez1991/quorum-sec-scan/blob/main/README.md).

---

## 0. O que já foi entregue desde a v0.2.3 (resumo)

Estas recomendações do documento original **já estão no código v0.7.4** — os detalhes ficam
inline em cada eixo, com o marcador **[IMPLEMENTADO v0.7.4]**:

- [x] **Observabilidade de execução.** `--metrics <arquivo>` emite métricas em formato
      **Prometheus text-format** (`report.WriteMetrics`, `internal/report/metrics.go`) e
      `--log-format text|json` estrutura o log de progresso em stderr (`scan.go`, `logf`). *(AU1, U1-parcial)*
- [x] **Caps de DoS.** `QUORUM_MAX_OUTPUT_BYTES` (default **512 MiB**, `internal/adapter/adapter.go`
      `capWriter`/`maxOutputBytes`) aborta scanners que despejam saída gigante; `QUORUM_MAX_TARGET_BYTES`
      (default **20 GiB**, `scan.go` `checkTargetSize`) recusa árvores patológicas antes de escanear. *(mitiga A1/A2)*
- [x] **Supply chain endurecida.** Atestação **SLSA build-provenance** e **SBOM SPDX atestada**
      (`actions/attest-build-provenance`, `actions/attest-sbom`) para a **imagem** e **por-binário**
      (GoReleaser + syft), além do `sbom: true` do BuildKit; **cosign keyless com retry**; bases
      pinadas por `@sha256:`; kubescape/tfsec/terrascan/regula/conftest verificados por **checksum**;
      `THIRD_PARTY_NOTICES.md`. *(S3/D2, S1-parcial, S2-parcial)*
- [x] **Consenso multi-cloud e k8s.** Crosswalk derivado de saída real cobre AWS/Azure/GCP
      (`crosswalk/{aws,azure,gcp}.yaml`, hub AVD) e Kubernetes (`crosswalk/k8s.yaml`, hub `C-####`
      do kubescape); tfsec auto-correlaciona com trivy (AVD nativo). *(cumpre a promessa de E2)*
- [x] **Auto-mount do socket Docker.** O Action (`action.yml`) monta `/var/run/docker.sock`
      automaticamente em `type: image`, evitando o falso-zero ao escanear imagem local. *(fecha classe de U4)*
- [x] **Tag móvel `v0` automatizada.** `tag-major.yml` avança `v0` a cada release semver. *(D4)*
- [x] **Hardening de I/O.** `--output` com `filepath.Clean` e perm `0600`; cache `aliases.json`
      `0600` + `schemaVersion` (`internal/cache/store.go`); id do OSV validado + `url.PathEscape`
      (`internal/alias/osv.go`); target iniciando com `-` recusado (`validateTargetRef`); redaction
      de segredos (`redactSecretText`); DB do Grype com `GRYPE_DB_VALIDATE_AGE=false` (não expira).
- [x] **Cobertura de testes no CI** (`ci.yml`, `go test -race -coverprofile`) e **docs no GitHub Pages** (MkDocs Material, `docs.yml`).

**Continua em aberto** (detalhado adiante): consenso de **RBAC** (single-engine — kubescape RBAC
exige contexto de cluster), **pin do pip do Checkov com hashes**, **mais cobertura de crosswalk**,
**par de consenso para o Dockle** (posture de imagem sem segunda engine), concorrência com teto
(A1), `--format table` (U2), `--require-scanners` (U4), pin de actions por SHA (D1) e imagem non-root (S4).

---

## 1. Como ler este documento

Cada recomendação usa esta convenção:

- **Status:** `[IMPLEMENTADO v0.7.4]`, `[PARCIAL]` ou `[ABERTO]`.
- **Esforço:** `P` (pequeno, ≤ 1 dia), `M` (médio, 2–5 dias), `G` (grande, > 1 semana).
- **Impacto:** `Alto`, `Médio`, `Baixo` — efeito sobre confiabilidade, segurança da cadeia,
  experiência de CI ou custo operacional.
- **Âncora no código:** arquivo/função onde a mudança incide.

```mermaid
quadrantChart
    title Priorizacao impacto x esforco (backlog aberto v0.7.4)
    x-axis "Esforco baixo" --> "Esforco alto"
    y-axis "Impacto baixo" --> "Impacto alto"
    quadrant-1 "Planejar"
    quadrant-2 "Fazer ja (quick wins)"
    quadrant-3 "Backlog"
    quadrant-4 "Avaliar custo/beneficio"
    "Limitar concorrencia (A1)": [0.30, 0.82]
    "require-scanners (U4)": [0.18, 0.80]
    "Pin pip Checkov (S1)": [0.30, 0.78]
    "Pin actions por SHA (D1)": [0.20, 0.72]
    "Validar saida vazia (A2)": [0.40, 0.75]
    "NO_COLOR / TTY (U1)": [0.15, 0.45]
    "Cache flush em lote (P1)": [0.25, 0.55]
    "--format table (U2)": [0.45, 0.60]
    "Alias concorrente (P3)": [0.55, 0.66]
    "RBAC consensus": [0.70, 0.62]
    "Mais crosswalk (E2)": [0.55, 0.68]
    "Imagem non-root (S4)": [0.45, 0.55]
```

---

## 2. Arquitetura

### A1. Limitar a concorrência de scanners pesados (fan-out sem teto)

- **Status.** `[ABERTO]` (mitigação parcial via caps de DoS). O orquestrador continua fazendo
  fan-out **ilimitado**.
- **Problema.** `orchestrator.Run` (`internal/orchestrator/orchestrator.go`) ainda dispara um
  goroutine por adapter de uma vez (`for _, a := range adapters { go func() {...} }`, sem
  `MaxConcurrency`/semáforo). Com os **12 scanners** do `:full` — agora incluindo três engines
  pesadas de Python (Checkov, KICS+assets, e o próprio ecossistema IaC) — a pressão de memória
  em runner pequeno é maior que na v0.2.3. O comentário de `defaultProbeTime = 60s` segue
  reconhecendo "while every scanner launches at once on a memory-constrained runner", e `runOne`
  ainda diagnostica OOM pós-morte (`killedSignal`, "version probe killed — likely out of memory").
  O que **mudou**: os caps `QUORUM_MAX_OUTPUT_BYTES`/`QUORUM_MAX_TARGET_BYTES` já barram uma classe
  de OOM (saída/alvo gigantes), mas **não** limitam o número de processos simultâneos.
- **Recomendação.** Introduzir `Options.MaxConcurrency` (default = `runtime.NumCPU()`,
  configurável via flag `--max-concurrency` ou env `QUORUM_MAX_CONCURRENCY`) e usar um
  semáforo com buffer (`chan struct{}`) ou `golang.org/x/sync/errgroup` com `SetLimit`.
  Tratar mitigação de OOM como controle de admissão, não só como diagnóstico pós-morte.
- **Esforço:** P–M. **Impacto:** Alto (estabilidade do `:full` com 12 scanners em runners
  pequenos — o caso de uso primário de CI).

### A2. Validar a saída de cada scanner antes de parsear (contrato em runtime)

- **Status.** `[PARCIAL]`. A truncagem por excesso já é detectada; JSON vazio ainda passa.
- **Problema.** `runCmd` (`internal/adapter/adapter.go`) trata "exit != 0 mas com stdout" como
  sucesso (convenção *findings-found*), o que é correto. **Avanço v0.7.4:** o `capWriter` marca
  `over` quando a saída passa do cap e `runCmd` **falha limpo** ("output exceeded N bytes —
  aborting to avoid OOM"), evitando parsear um dump truncado por estouro. **Ainda em aberto:** um
  JSON sintaticamente válido mas **vazio** (`{}`) — ou morto no meio do dump sem estourar o cap —
  produz *0 findings* com status `ran`, indistinguível de "scanner rodou e não achou nada".
- **Recomendação.** Adicionar validação leve por adapter: (a) checar que a saída decodifica para a
  estrutura esperada e que campos-âncora existem (ex.: `Results` presente no Trivy); (b) quando o
  exit foi != 0 **e** o JSON não tem o shape esperado, marcar o run como `error` com mensagem clara
  em vez de `ran/0 findings`. Reaproveitar as fixtures de contrato (`internal/adapter/testdata`,
  `realdata_test.go`) como *golden* dessa validação — agora com 12 adapters cobertos.
- **Esforço:** M. **Impacto:** Alto (evita falso negativo silencioso — o anti-objetivo declarado
  do produto, DESIGN §14).

### A3. Tornar o pipeline de enriquecimento *streamável* e observável

- **Status.** `[PARCIAL]`. As métricas de pipeline já existem via `--metrics`; a paralelização
  do enriquecimento não.
- **Problema.** `Correlator.Enrich` (`internal/correlate/correlate.go`) percorre **todos** os
  findings em um único laço sequencial e, para `VULN`, chama `Alias.Canonical` um id por vez,
  cada um podendo bater na rede (OSV). Resolução de alias, crosswalk e keying acontecem juntos.
  O que **mudou**: o reporter `--metrics` já expõe agregados por-scanner e de consenso, dando o
  ponto de instrumentação que faltava.
- **Recomendação.** Separar "resolução de alias" (I/O-bound, paralelizável — ver P3) de
  "crosswalk + keying" (CPU puro, determinístico). Estender `--metrics` com contadores de
  resolução (cache vs OSV vs local) e `unmapped`.
- **Esforço:** M. **Impacto:** Médio.

### A4. Perfis de imagem (`:sca`, `:iac`, `:k8s`)

- **Status.** `[ABERTO]`. Ainda existem apenas `:full` e `:slim`.
- **Problema.** Hoje há `:full` (todos os 12 scanners, `linux/amd64`) e `:slim` (orquestrador,
  `amd64`+`arm64`), ambos no GHCR. O `:full` embute Python+Checkov+KICS, terrascan/tfsec/regula/
  conftest, Grype DB pré-cacheado etc., resultando em imagem grande (DESIGN §12 "evitar a
  imagem-monstro"). Muitos pipelines só fazem SCA.
- **Recomendação.** Adicionar variantes por perfil no `release.yml` (matriz) que embutem apenas
  o subconjunto de binários necessário, reaproveitando o mesmo `Dockerfile.full` parametrizado
  por estágio. Cada perfil mapeia para o conjunto de adapters daquele tipo (SCA = trivy+grype;
  IaC = checkov+kics+terrascan+tfsec+regula+conftest; K8s = kubescape+polaris+kube-score).
- **Esforço:** M. **Impacto:** Médio (custo de pull/armazenamento em CI; ver Custos).

---

## 3. Segurança (da própria cadeia)

### S1. Pinar TODAS as ferramentas do `:full` por digest/checksum imutável

- **Status.** `[PARCIAL]`. Bases e a maioria dos scanners já pinados/verificados; **Checkov (pip)**
  ainda pendente.
- **Problema.** **Avanço v0.7.4:** as **bases** do `Dockerfile.full` estão pinadas por `@sha256:`
  e **kubescape, tfsec, terrascan, regula e conftest** passaram a ser verificados por **checksum**
  fixado (além de Trivy/KICS já pinados na v0.2.3). **Ainda em aberto:** o **Checkov** é instalado
  via `pip install "checkov==..."` **sem `--require-hashes`**, então a resolução transitiva do pip
  permanece mutável — um pacote comprometido entra no *trust boundary* (DESIGN §12).
- **Recomendação.**
  - [x] Substituir `curl | sh` por artefato versionado + verificação de **checksum** para
        Grype/Syft/Kubescape/tfsec/terrascan/regula/conftest.
  - [ ] Para Checkov, fixar `checkov==<ver>` **com hashes** (`pip install --require-hashes` +
        `requirements.txt` gerado por `pip-compile --generate-hashes`).
  - [x] Documentar a re-resolução de digests (`docker buildx imagetools inspect`).
- **Esforço:** P–M (restante). **Impacto:** Alto (integridade da cadeia distribuída aos usuários).

### S2. Cosign-verificar os binários de scanner no build (não só confiar no installer)

- **Status.** `[PARCIAL]`. Integridade por checksum coberta; proveniência por assinatura upstream, não.
- **Problema.** **Avanço v0.7.4:** o checksum fixado no build garante **integridade** dos binários
  baixados. **Ainda em aberto:** Anchore (Grype/Syft) e Kubescape publicam **assinaturas cosign
  próprias** que o build não verifica — falta o gate de **proveniência** upstream.
- **Recomendação.** No estágio de runtime do `Dockerfile.full`, após baixar cada binário, rodar
  `cosign verify-blob`/`cosign verify` com a identidade OIDC do projeto upstream, falhando o build
  se a verificação falhar. Complementa S1 (checksum = integridade; cosign = proveniência).
- **Esforço:** M. **Impacto:** Médio–Alto.

### S3. Estender SLSA/atestação aos artefatos do GoReleaser

- **Status.** `[IMPLEMENTADO v0.7.4]`.
- **O que foi feito.** O `release.yml` agora gera **SLSA build-provenance** e **SBOM SPDX atestada**
  tanto para a **imagem** (`actions/attest-build-provenance@v2`, `actions/attest-sbom@v2`,
  `anchore/sbom-action`, além do `sbom: true`/`provenance: true` do BuildKit) quanto **por-binário**
  no canal GoReleaser (`anchore/sbom-action/download-syft` + `sboms:` no `.goreleaser.yaml`),
  reverificados end-to-end com `gh attestation verify`. A assimetria entre os dois canais de
  distribuição foi fechada.
- **Follow-up.** Manter a paridade quando novos artefatos entrarem no release.
- **Esforço:** — (concluído). **Impacto:** Médio. (Ver Q4 / DevOps.)

### S4. Endurecer a imagem em runtime (usuário não-root, capabilities, FS read-only)

- **Status.** `[ABERTO]`. O `Dockerfile.full` ainda **não** declara `USER` (roda como `root`).
- **Problema.** O `Dockerfile.full` termina como `root`, com `docker-cli` instalado (para scan de
  imagem). Rodar como root amplia o raio de impacto se um scanner embutido tiver RCE ao processar
  entrada hostil. Com 12 scanners, a superfície de parsing cresceu.
- **Recomendação.** Criar usuário não-root e `USER quorum`; documentar execução com `--read-only`,
  `--cap-drop ALL` e o mínimo de bind-mounts. Quando o socket do Docker for necessário para
  `--type image`, documentar o trade-off (o Action já auto-monta o socket — deixar explícito o
  contrato de confiança dessa montagem).
- **Esforço:** M. **Impacto:** Médio.

### S5. Self-scan do próprio Quorum no CI

- **Status.** `[PARCIAL]`. Cobertura de testes no CI já roda; scanner de vulnerabilidade sobre o
  próprio repo/imagem, não.
- **Problema.** **Avanço v0.7.4:** o `ci.yml` agora roda `go test -race -covermode=atomic
  -coverprofile=coverage.out ./...` e publica a cobertura no *summary*. **Ainda em aberto:** o CI
  **não** roda `govulncheck`, `golangci-lint` nem o próprio Quorum/Trivy contra o repositório/imagem.
  "A ferramenta de segurança que não se escaneia" continua um mau sinal.
- **Recomendação.** Adicionar passo que roda Trivy/govulncheck contra o repo e a imagem, e faz
  upload do SARIF para o GitHub code scanning — dogfooding do próprio Quorum.
- **Esforço:** P. **Impacto:** Médio. (Ver Q2 e Automação.)

### S6. Consenso de RBAC (single-engine) — lacuna conhecida e documentada

- **Status.** `[ABERTO]` (documentado como limitação por design atual).
- **Problema.** O crosswalk k8s (`crosswalk/k8s.yaml`) já cruza **kubescape × polaris × kube-score**
  para postura de workload (privilege-escalation, privileged, non-root, limits de cpu/mem, probes,
  read-only-fs, linux-hardening, automount-SA, network-policy, host-network, host-PID/IPC,
  capabilities, secrets). Porém **RBAC** segue **single-engine**: o consenso de RBAC do kubescape
  precisa de **contexto de cluster ativo** (não é derivável só de manifests estáticos), então não
  há segunda engine para corroborar — findings de RBAC saem sem multi-detecção.
- **Recomendação.** Documentar explicitamente a lacuna no relatório (marca de `single-engine` para
  a família RBAC) e, como proposta, avaliar um adapter com contexto de cluster opcional (`--type
  cluster`) que habilite o cruzamento — mantendo o modo estático como default.
- **Esforço:** M–G. **Impacto:** Médio (transparência do consenso k8s).

---

## 4. UX (experiência de CI/linha de comando)

### U1. Respeitar `NO_COLOR` e detecção de TTY na saída de progresso

- **Status.** `[PARCIAL]`. O log de progresso já é estruturável (`--log-format json`); política de
  cor/TTY, não.
- **Problema.** **Avanço v0.7.4:** `--log-format text|json` (`scan.go`, `logf`) permite emitir o
  progresso como JSON estruturado em CI, o que ajuda a separar o ruído de stderr de 12 scanners.
  **Ainda em aberto:** a saída humana (`logf` prefixo `[quorum] `, `printSummary`) usa texto puro
  sem política de cor, e `printSummary` desenha *box-drawing* Unicode (`──`) que pode sair ilegível
  em terminais legados/Windows não-UTF.
- **Recomendação.** Centralizar a saída humana atrás de um helper que: (a) honra `NO_COLOR`
  (https://no-color.org) e `--no-color`; (b) detecta se stderr é TTY (`golang.org/x/term.IsTerminal`);
  (c) cai para ASCII puro quando não-TTY ou `NO_COLOR`. Adotar **antes** de introduzir cores.
- **Esforço:** P. **Impacto:** Médio (legibilidade de logs em CI e Windows).

### U2. Saída legível por humano além de SARIF/JSON/XML (`--format table`)

- **Status.** `[ABERTO]`. `report.ParseFormat` ainda aceita apenas `sarif|json|xml`.
- **Problema.** O único resumo humano é o `printSummary` em stderr (contagem por severidade +
  status por scanner). Para uso interativo/local, não há tabela de findings legível em stdout.
- **Recomendação.** Adicionar `--format table` (e talvez `markdown`) que lista os `MergedFinding`
  com `severity`, `detectedBy`, `detectionCount`, `confidence` e localização — ótimo para PR
  comments e execução local (habilita AU3).
- **Esforço:** M. **Impacto:** Médio.

### U3. Mensagens de erro acionáveis em mais pontos do fluxo

- **Status.** `[PARCIAL]`. Alguns pontos melhoraram; a padronização geral, não.
- **Problema.** **Avanço v0.7.4:** o probe já tem mensagens excelentes (OOM, slow start) e o
  crosswalk ganhou *fallback* para `/opt/quorum/crosswalk` quando `./crosswalk` está ausente
  (`resolveCrosswalkDir`), evitando "0 regras carregadas" silencioso ao rodar `docker run … scan .`.
  **Ainda em aberto:** `crosswalk.Load` falho ainda retorna `"loading crosswalk: %w"` cru;
  `LoadBaseline` retorna o erro cru.
- **Recomendação.** Padronizar erros de runtime/uso (exit 2) com a tríade *o que falhou → por
  que → como corrigir*, no estilo do probe. Ex.: crosswalk vazio avisando "0 regras carregadas —
  misconfigs ficarão `unmapped`".
- **Esforço:** P. **Impacto:** Médio.

### U4. Aviso explícito quando nenhum scanner rodou

- **Status.** `[ABERTO]` no CLI; parcialmente coberto no Action.
- **Problema.** `printSummary` já imprime *"0 findings is not proof of safety"*. Mas se **todos**
  os scanners ficaram `unavailable/skipped/timeout`, o relatório sai com 0 findings e exit 0.
  **Avanço v0.7.4:** o Action (`action.yml`) auto-monta `/var/run/docker.sock` em `type: image`
  e avisa quando o socket está ausente, fechando a causa mais comum do falso-zero de imagem local.
  **Ainda em aberto:** não há, no CLI, `--require-scanners` que transforme "0 scanners rodaram" em
  falha.
- **Recomendação.** Quando `count(status==ran) == 0`, emitir aviso destacado e oferecer flag opt-in
  `--require-scanners` (ou `--fail-if-no-scanner`) que retorna exit 2 — sem mudar o default.
- **Esforço:** P. **Impacto:** Alto (corrige a classe de falso negativo mais perigosa).

---

## 5. Performance

### P1. Persistir o cache de alias em lote (evitar reescrever o arquivo inteiro por chave)

- **Status.** `[ABERTO]` (o hardening do cache landou; o flush em lote não).
- **Problema.** `cache.Store.Put` (`internal/cache/store.go`) ainda **serializa e regrava o JSON
  inteiro a cada chamada** (snapshot completo → `MarshalIndent` → write-temp → rename). Em scan de
  imagem grande com centenas de CVEs novos, é O(n²) em I/O. **Avanço v0.7.4:** o arquivo ganhou
  `schemaVersion` e perm `0600` (write-temp+rename atômico mantido) — mais robusto, mas ainda
  flush-por-`Put`.
- **Recomendação.** Adicionar modo *batched*: acumular `Put` em memória e fazer **um único flush**
  ao final (`Store.Flush()` chamado em `runScan` após `Enrich`), mantendo o flush-por-`Put` como
  fallback. Preserva atomicidade do rename e o `schemaVersion`.
- **Esforço:** P. **Impacto:** Médio.

### P2. Reaproveitar versão já obtida no probe (evitar `Version()` duas vezes)

- **Status.** `[ABERTO]`.
- **Problema.** `runOne` chama `a.Version(verCtx)` no probe; em seguida vários adapters chamam
  `Version` de novo dentro de `Run` para carimbar `ScannerVersion`. Dois `exec` do binário por
  scan — multiplicado agora por **12** scanners no `:full`.
- **Recomendação.** Passar a versão já resolvida para `Run` (via `Target`/`RunContext`) ou cachear
  a versão por adapter dentro de uma execução.
- **Esforço:** P. **Impacto:** Baixo–Médio.

### P3. Resolver aliases de VULN concorrentemente (com pool limitado)

- **Status.** `[ABERTO]`.
- **Problema.** `Enrich` resolve aliases **um id por vez** e cada um pode bater no OSV
  (`OSVClient.Aliases`, timeout + retries com backoff; agora com id validado + `url.PathEscape`).
  Centenas de CVEs únicos não cacheados = centenas de round-trips sequenciais. Em `--offline` o
  ponto é nulo; online (default) é o maior gargalo do pipeline.
- **Recomendação.** Deduplicar ids antes da resolução, resolver o conjunto único em paralelo com
  pool limitado (respeitando rate-limit do OSV) e mapear de volta. Combinar com P1 (flush único).
- **Esforço:** M. **Impacto:** Médio–Alto (latência de scans online em CI).

### P4. Reutilizar a DB do Grype/Trivy entre execuções

- **Status.** `[PARCIAL]`. Resolvido no `:full`; orientação para `:slim`/binário nativo, não.
- **Problema.** **Avanço v0.7.4:** o `:full` pré-cacheia a DB do Grype em `/opt/grype/db` com
  `GRYPE_DB_AUTO_UPDATE=false` **e** `GRYPE_DB_VALIDATE_AGE=false` (a DB congelada **não expira**,
  então não força re-download em runner offline). **Ainda em aberto:** em uso `:slim`/binário
  nativo cada runner pode re-baixar a DB, sem orientação no doc para montar/persistir esse cache.
- **Recomendação.** Documentar (e talvez expor via flag/env) o reuso de `GRYPE_DB_CACHE_DIR` e do
  cache de DB do Trivy montados como cache de CI.
- **Esforço:** P (doc). **Impacto:** Médio (latência de cold start).

---

## 6. Custos

### C1. Reduzir tamanho do `:full` (multi-stage agressivo / perfis)

- **Status.** `[ABERTO]`.
- **Problema.** O `:full` carrega Python+pip+venv (Checkov), a stack IaC (kics, terrascan, tfsec,
  regula, conftest), git, docker-cli, tar/curl e a DB do Grype congelada. Com 12 scanners a imagem
  cresceu; pesa em egress do GHCR e tempo de pull a cada job.
- **Recomendação.** (a) Remover ferramentas de build (`curl`, `tar`, headers de pip) do estágio
  final via multi-stage; (b) oferecer perfis (A4) para pipelines SCA não puxarem o stack Python;
  (c) limpeza de `*.pyc`/`--no-cache-dir`.
- **Esforço:** M. **Impacto:** Médio (custo recorrente de CI).

### C2. Cache de camadas de build no release (já parcialmente feito)

- **Status.** `[PARCIAL]`.
- **Problema.** O `release.yml` já usa `cache-from/cache-to: type=gha`. O custo restante é o
  `grype db` em todo build.
- **Recomendação.** Cachear a DB do Grype como camada estável (versão fixada) para que rebuilds
  sem bump não re-baixem; documentar a cadência de refresh (relaciona-se a AU4).
- **Esforço:** P. **Impacto:** Baixo–Médio.

---

## 7. Escalabilidade

### E1. Limite e priorização do fan-out por classe de scanner

- **Status.** `[ABERTO]`.
- **Problema.** Mesmo com A1 (teto global), os 12 scanners têm perfis de recurso muito diferentes:
  Checkov/KICS (Python) são lentos de iniciar e pesados de memória; Dockle e kube-score são leves.
  Um teto único trata todos igual.
- **Recomendação.** Permitir *pesos* por adapter (via `Capabilities`/metadado) e um escalonador que
  não rode dois scanners "pesados" ao mesmo tempo em runners pequenos. Começar simples: classe
  `heavy|light` e teto separado para *heavy*.
- **Esforço:** M. **Impacto:** Médio.

### E2. Crosswalk como ativo escalável (validação + cobertura)

- **Status.** `[PARCIAL]`. A cobertura cresceu muito; a automação de validação/relatório, não.
- **Problema.** **Avanço v0.7.4:** o crosswalk deixou de ser só SCA e passou a **ativar o consenso
  multi-cloud e k8s**, derivado de saída real com o viés *"false split > false merge"*:
  `crosswalk/{aws,azure,gcp}.yaml` (hub AVD: S3/IAM/EBS/SG/RDS/KMS/CloudTrail/VPC-flow-logs, Azure
  Storage/Key Vault, GCP bucket/firewall/SQL) e `crosswalk/k8s.yaml` (hub `C-####` do kubescape,
  cruzando **kubescape × polaris × kube-score**). O tfsec auto-correlaciona com trivy (AVD nativo).
  **Ainda em aberto:** a cobertura é dívida conhecida (DESIGN §14) e manter consistência YAML à mão
  não escala; falta validador em CI, relatório de cobertura e a **lacuna do Dockle** (ver E3).
- **Recomendação.** (a) Validador de schema do crosswalk em CI (campos obrigatórios, IDs únicos,
  AVD/`C-####` bem-formados); (b) relatório de cobertura (% de regras de cada scanner com
  mapeamento, gerado das fixtures reais); (c) métrica de `unmapped` exposta em `--metrics`.
- **Esforço:** M. **Impacto:** Médio (qualidade do consenso de MISCONFIG/K8S).

### E3. Par de consenso para o Dockle (posture de imagem single-engine)

- **Status.** `[ABERTO]` (lacuna conhecida).
- **Problema.** A postura de configuração de **imagem** (CIS Docker Benchmark) é hoje coberta
  **apenas pelo Dockle** — não há segunda engine para corroborar esses findings, então eles saem
  sem multi-detecção (analogamente ao RBAC em S6). Diferente de MISCONFIG/IaC e k8s workload, que
  já têm 2–3 engines cruzadas.
- **Recomendação.** Avaliar um *peer* para a família de posture de imagem (ex.: Trivy config/image
  checks ou hadolint para Dockerfile) e mapeá-lo no crosswalk contra os controles do Dockle;
  enquanto não houver, marcar a família como `single-engine` no relatório.
- **Esforço:** M. **Impacto:** Médio (transparência do consenso de imagem).

### E4. Saída para alvos com volume alto de findings

- **Status.** `[ABERTO]`.
- **Problema.** Hoje `report.Write` monta tudo em `bytes.Buffer` antes de gravar (`emit` em
  `scan.go`). Para imagens com milhares de vulns, mantém todo o relatório em memória.
- **Recomendação.** Streaming opcional do writer para o `io.Writer` de destino (JSON Lines / SARIF
  streaming) quando o volume justificar; manter buffer como default.
- **Esforço:** M. **Impacto:** Baixo (caso de cauda).

---

## 8. Qualidade

### Q1. Cobertura de erro nos parsers (fuzz + golden de saída malformada)

- **Status.** `[ABERTO]`. A base de contract tests cresceu para 12 adapters; falta a entrada hostil.
- **Problema.** Há contract tests por adapter contra fixtures reais (`internal/adapter/testdata`,
  `realdata_test.go`) — agora cobrindo os 12 scanners. Falta cobrir **entrada hostil/malformada**
  (JSON truncado, campos faltando, números fora de faixa).
- **Recomendação.** Adicionar `go test -fuzz` nos parsers e *golden tests* com fixtures
  deliberadamente quebradas, casados com a validação de A2.
- **Esforço:** M. **Impacto:** Médio.

### Q2. `golangci-lint` e `govulncheck` no CI

- **Status.** `[PARCIAL]`. Cobertura de testes landou; linter abrangente e checagem de vuln, não.
- **Problema.** **Avanço v0.7.4:** o `ci.yml` roda `go test -race -coverprofile` e publica
  cobertura. **Ainda em aberto:** não há `golangci-lint` nem `govulncheck` das dependências Go.
- **Recomendação.**
  - [ ] Adicionar `golangci-lint` (errcheck, staticcheck, gocritic, gosec).
  - [ ] Adicionar `govulncheck ./...` como passo obrigatório.
  - [x] Reportar cobertura (`go test -coverprofile`) no *summary*.
- **Esforço:** P. **Impacto:** Médio.

### Q3. Teste end-to-end determinístico do consenso (além do e2e.yml)

- **Status.** `[ABERTO]`.
- **Problema.** Há `e2e.yml` (consensus). Vale garantir que a **matemática do consenso**
  (`confidence`, `detectionCount`, `aggregateSeverity`) tenha testes de tabela cobrindo os pesos de
  DESIGN §9 e os limites (clamp 0..1, log normalizado), agora com mais famílias de engine
  (`consensus.scannerCategory` cruzando 12 scanners).
- **Recomendação.** Testes de unidade explícitos para `confidence(...)` com casos-âncora (3 linters
  na mesma linha vs SCA+IaC concordando; kubescape+polaris+kube-score no mesmo controle k8s).
- **Esforço:** P–M. **Impacto:** Médio.

### Q4. Documentar e versionar o esquema de saída (JSON/SARIF) como contrato

- **Status.** `[ABERTO]`.
- **Problema.** O JSON é "dump direto de `[]MergedFinding`"; consumidores (DefectDojo, scripts)
  dependem desse shape. Não há versionamento explícito do esquema além de
  `partialFingerprints["quorum/v1"]`.
- **Recomendação.** Publicar um JSON Schema do output e um teste que falha se o shape mudar sem bump
  de versão do esquema. Trata a saída como API pública (mesmo sem REST).
- **Esforço:** M. **Impacto:** Médio.

---

## 9. DevOps

### D1. Pin de actions de terceiros por SHA

- **Status.** `[ABERTO]`.
- **Problema.** Os workflows ainda usam tags móveis (`actions/checkout@v4`, `actions/setup-go@v5`,
  `docker/build-push-action@v6`, `sigstore/cosign-installer@v3`, `actions/attest-*@v2`, etc.). Tags
  de actions são mutáveis — mesmo risco de supply chain que o produto combate (DESIGN §12), agora
  mais crítico porque o release faz atestação/assinatura.
- **Recomendação.** Pinar cada `uses:` por `@<sha40>` e usar Dependabot/Renovate para bumps
  controlados. Coerente com o discurso de segurança da cadeia do próprio Quorum.
- **Esforço:** P. **Impacto:** Médio–Alto.

### D2. SBOM dos binários no release (paridade com a imagem)

- **Status.** `[IMPLEMENTADO v0.7.4]`. Ver S3 — `sboms:` no `.goreleaser.yaml` + `attest-sbom`
  por-binário fecham a paridade com a imagem.
- **Follow-up.** Manter a paridade ao adicionar novos artefatos de release.
- **Esforço:** — (concluído). **Impacto:** Médio.

### D3. Verificação de reprodutibilidade / `make` targets completos

- **Status.** `[ABERTO]`.
- **Problema.** O `Makefile` cobre `test/vet/build/docker-full`. Falta um alvo único de pré-release
  (lint + vuln + sbom local + smoke do `:full`) para reduzir surpresa no CI.
- **Recomendação.** Alvo `make ci` que reproduz localmente o pipeline, incluindo `cosign verify` da
  imagem recém-construída (o Action já cosign-verifica a imagem antes de rodar).
- **Esforço:** P. **Impacto:** Baixo–Médio.

### D4. Tag móvel `v0` do Action: automatizar e proteger

- **Status.** `[IMPLEMENTADO v0.7.4]`.
- **O que foi feito.** O workflow dedicado `tag-major.yml` avança a tag móvel **`v0`** (major/minor)
  para o commit recém-lançado a cada release semver, separado do build de imagens. O README orienta
  `uses: Martinez1991/quorum-sec-scan@v0` (pin por `@<sha>` em produção).
- **Follow-up.** Documentar a política de pin no README/docs de release.
- **Esforço:** — (concluído). **Impacto:** Médio.

---

## 10. Automação

### AU1. `--metrics` (telemetria de execução em formato consumível)

- **Status.** `[IMPLEMENTADO v0.7.4]`.
- **O que foi feito.** `--metrics <arquivo>` (`scan.go`, `writeMetricsFile` → `report.WriteMetrics`,
  `internal/report/metrics.go`) emite métricas em **formato Prometheus text-format** (para
  `node_exporter` textfile collector ou Pushgateway): por-scanner (`status`, `durationMs`,
  `findings`, `version` — dados de `ScannerRun`), agregados de consenso (`merged`, `multiDetected`,
  `bySeverity`) e do pipeline. Complementado por `--log-format text|json` para o log de progresso.
- **Follow-up.** Estender com contadores de cache de alias (hits vs OSV) e `unmapped` (ver A3/E2).
- **Esforço:** — (concluído). **Impacto:** Médio (observabilidade de CI sem inventar daemon).

### AU2. Geração de baseline assistida (`--write-baseline`)

- **Status.** `[ABERTO]`.
- **Problema.** Adotar `--fail-on` exige um baseline (`.quorumignore`) montado à mão a partir dos
  fingerprints do relatório (README "Baseline"). Fricção de adoção.
- **Recomendação.** Flag `--write-baseline <arquivo>` que escreve os fingerprints atuais (com
  comentários: título, severidade, scanners) para o usuário triar. Nunca suprime silenciosamente;
  apenas materializa o que já está no relatório.
- **Esforço:** P–M. **Impacto:** Médio (adoção do gate em CI).

### AU3. PR decoration / comentário automático

- **Status.** `[ABERTO]`.
- **Problema.** O Action sobe SARIF (GitHub code scanning), mas não há resumo legível no PR.
- **Recomendação.** Passo opcional no Action que posta um comentário com o resumo de consenso
  (reaproveitando `--format table/markdown` de U2). Mantém o produto CLI-only; a automação vive no
  Action.
- **Esforço:** M. **Impacto:** Médio.

### AU4. Atualização agendada da DB de vulnerabilidades / rebuild do `:full`

- **Status.** `[ABERTO]` (urgência reduzida por `GRYPE_DB_VALIDATE_AGE=false`).
- **Problema.** A DB do Grype no `:full` é "frozen as of build time"; sem rebuild, fica velha.
  **Avanço v0.7.4:** `GRYPE_DB_VALIDATE_AGE=false` evita que a DB congelada quebre scans offline
  por expiração — mas ela continua envelhecendo de fato.
- **Recomendação.** Workflow agendado (cron) que rebuilda e re-publica `:full` periodicamente (sem
  novo semver), atualizando apenas a DB; assinatura/atestação seguem o mesmo fluxo (SLSA + SBOM
  atestada + cosign).
- **Esforço:** M. **Impacto:** Médio.

### AU5. Passthrough por scanner e auto-mount de socket (entregue)

- **Status.** `[IMPLEMENTADO v0.7.4]`.
- **O que foi feito.** (a) `QUORUM_<SCANNER>_ARGS` (`internal/adapter/adapter.go`, `extraArgs`)
  permite ampliar a cobertura ou passar chave de plataforma sem tocar no adapter — ex.:
  `QUORUM_CHECKOV_ARGS="--bc-api-key <key>"` destrava políticas Prisma Cloud/Bridgecrew pelo Checkov
  OSS embutido; o Action expõe `trivy-args`/`checkov-args`/etc. (b) O Action (`action.yml`)
  auto-monta `/var/run/docker.sock` em `type: image` (input `docker-socket` para forçar/desativar),
  eliminando o falso-zero ao escanear imagem construída localmente, e **cosign-verifica** a imagem
  antes de rodar.
- **Follow-up.** Nenhum imediato.
- **Esforço:** — (concluído). **Impacto:** Médio–Alto (cobertura e correção de falso-zero).

---

## 11. Itens marcados N/A (com justificativa)

Esta fronteira arquitetural segue **inalterada da v0.2.3 à v0.7.4**: o produto cresceu em
profundidade (mais scanners, consenso multi-cloud/k8s, supply chain endurecida), não em superfície.

| Tema do template | Status | Justificativa |
|---|---|---|
| Frontend web / SPA | **N/A** | Quorum é CLI/Docker only ("no panel, no daemon", README). Não há UI. |
| Banco de dados relacional | **N/A** | Persistência é apenas o cache JSON de aliases (`internal/cache`, `schemaVersion`+`0600`). Sem RDBMS por design (DESIGN §7 evita CGO/DB). |
| API REST HTTP de runtime | **N/A** | Integração é por exit code (0 ok / 1 gate / 2 erro) + SARIF/JSON/XML em CI. O único acesso de rede é OSV.dev (cliente HTTP de saída, id validado + `PathEscape`). |
| Autenticação / contas | **N/A** | Não há multiusuário nem sessão. Confiança vem de cosign/SLSA/SBOM atestada na distribuição. |
| IA / LLM | **N/A** | Consenso é determinístico (`correlationKey`, fórmula de `confidence`, crosswalk YAML), não estatístico/ML. |
| Orquestração de runtime K8s (Falco/Tetragon) | **N/A (futuro separado)** | Modelo de *stream*, não scan estático — produto à parte (DESIGN §2, §13). |

> **Proposta futura (claramente separada):** se algum dia houver demanda por agregação
> centralizada de resultados entre muitos pipelines, o caminho coerente com o design seria um
> **consumidor externo** do SARIF/JSON (ex.: DefectDojo), **não** embutir banco/API no Quorum.
> O fingerprint portável (`quorum/v1`) já foi pensado para isso (DESIGN §11).

---

## 12. Tabela priorizada (impacto × esforço)

Ordenada por prioridade sugerida. Itens **concluídos na v0.7.4** ficam ao final, por rastreabilidade.

| # | Eixo | Recomendação | Esforço | Impacto | Status | Prioridade |
|---|------|--------------|:------:|:------:|:------:|:----------:|
| A1 | Arquitetura | Limitar concorrência de scanners (semáforo/errgroup) | P–M | Alto | Aberto | P0 |
| U4 | UX | Aviso/flag quando nenhum scanner rodou (`--require-scanners`) | P | Alto | Aberto | P0 |
| A2 | Arquitetura | Validar saída (JSON vazio) antes de parsear | M | Alto | Parcial | P0 |
| S1 | Segurança | Pin do pip do Checkov com hashes (`--require-hashes`) | P–M | Alto | Parcial | P0 |
| D1 | DevOps | Pin de actions de terceiros por SHA | P | Médio–Alto | Aberto | P1 |
| Q2 | Qualidade | `golangci-lint` + `govulncheck` no CI | P | Médio | Parcial | P1 |
| S5 | Segurança | Self-scan (dogfooding: trivy/govulncheck) no CI | P | Médio | Parcial | P1 |
| P1 | Performance | Cache de alias com flush em lote | P | Médio | Aberto | P1 |
| U1 | UX | `NO_COLOR`/TTY antes de qualquer cor | P | Médio | Parcial | P1 |
| P3 | Performance | Resolução de alias concorrente + dedup | M | Médio–Alto | Aberto | P1 |
| U2 | UX | `--format table/markdown` | M | Médio | Aberto | P2 |
| U3 | UX | Mensagens de erro acionáveis (crosswalk vazio, baseline) | P | Médio | Parcial | P2 |
| AU2 | Automação | `--write-baseline` | P–M | Médio | Aberto | P2 |
| P2 | Performance | Reaproveitar versão do probe (não chamar `Version` 2x) | P | Baixo–Médio | Aberto | P2 |
| S2 | Segurança | Cosign-verify dos binários upstream no build | M | Médio–Alto | Parcial | P2 |
| S4 | Segurança | Imagem não-root + hardening de runtime | M | Médio | Aberto | P2 |
| S6 | Segurança | Consenso de RBAC (2ª engine / contexto de cluster) | M–G | Médio | Aberto | P2 |
| E3 | Escalabilidade | Par de consenso para o Dockle (posture de imagem) | M | Médio | Aberto | P2 |
| A4/C1 | Arquitetura/Custos | Perfis de imagem (`:sca/:iac/:k8s`) + redução de tamanho | M | Médio | Aberto | P2 |
| E2 | Escalabilidade | Validador + cobertura do crosswalk em CI | M | Médio | Parcial | P2 |
| Q1 | Qualidade | Fuzz/golden de saída malformada nos parsers | M | Médio | Aberto | P2 |
| Q3 | Qualidade | Testes de tabela da fórmula de consenso | P–M | Médio | Aberto | P2 |
| Q4 | Qualidade | JSON Schema versionado do output | M | Médio | Aberto | P2 |
| AU4 | Automação | Rebuild agendado do `:full` (DB fresca) | M | Médio | Aberto | P2 |
| P4 | Performance | Reuso documentado da DB Grype/Trivy em CI (`:slim`) | P | Médio | Parcial | P3 |
| AU3 | Automação | PR decoration via Action | M | Médio | Aberto | P3 |
| E1 | Escalabilidade | Pesos por classe de scanner (heavy/light) | M | Médio | Aberto | P3 |
| A3 | Arquitetura | Separar/observabilizar enriquecimento | M | Médio | Parcial | P3 |
| E4 | Escalabilidade | Writer streaming p/ relatórios enormes | M | Baixo | Aberto | P3 |
| C2 | Custos | Cache de camada da DB Grype no build | P | Baixo–Médio | Parcial | P3 |
| D3 | DevOps | Alvo `make ci` de pré-release | P | Baixo–Médio | Aberto | P3 |
| — | — | **Concluídos na v0.7.4** ↓ | | | | |
| AU1 | Automação | `--metrics` (Prometheus textfile) + `--log-format` | M | Médio | **Feito** | — |
| AU5 | Automação | Passthrough `QUORUM_<SCANNER>_ARGS` + auto-socket | M | Médio–Alto | **Feito** | — |
| S3/D2 | Segurança/DevOps | SLSA + SBOM SPDX atestada (imagem + binários) | P–M | Médio | **Feito** | — |
| D4 | DevOps | Automatizar tag móvel `v0` (`tag-major.yml`) | P | Médio | **Feito** | — |
| — | Segurança | Caps de DoS (`MAX_OUTPUT_BYTES`/`MAX_TARGET_BYTES`) | P | Médio | **Feito** | — |
| — | Segurança | Consenso multi-cloud/k8s (crosswalk aws/azure/gcp/k8s) | G | Alto | **Feito** | — |

---

## 13. Roadmap sugerido por release

O bloco entregue reúne o que já está na v0.7.4; os próximos blocos são backlog, não comportamento atual.

```mermaid
flowchart LR
    subgraph entregue["Entregue ate v0.7.4"]
        m1["AU1 --metrics + --log-format"]
        m2["AU5 args passthrough + auto-socket"]
        m3["S3/D2 SLSA + SBOM atestada"]
        m4["Caps de DoS (bytes)"]
        m5["Consenso multi-cloud/k8s"]
        m6["D4 tag movel v0"]
    end
    subgraph v0_8["v0.8 (estabilidade + gate)"]
        a1["A1 limitar concorrencia"]
        u4["U4 require-scanners"]
        a2["A2 validar saida vazia"]
        s1["S1 pin pip Checkov (hashes)"]
        d1["D1 pin actions SHA"]
    end
    subgraph v0_9["v0.9 (supply chain++ / consenso)"]
        s2["S2 cosign upstream"]
        s4["S4 imagem non-root"]
        s6["S6 consenso RBAC"]
        e3["E3 peer do Dockle"]
        e2["E2 crosswalk coverage em CI"]
    end
    subgraph v1_0["v1.0 (contrato estavel)"]
        a4["A4 perfis de imagem"]
        q4["Q4 schema versionado"]
        u2["U2 --format table"]
        au3["AU3 PR decoration"]
    end
    entregue --> v0_8 --> v0_9 --> v1_0
```

---

## Premissas

- A versão corrente analisada é **v0.7.4** (revisão 2026-07-04); afirmações refletem o código no
  estado atual do repositório (branch `main`), em especial: `internal/orchestrator/orchestrator.go`,
  `cmd/quorum/scan.go`, `cmd/quorum/root.go`, `internal/adapter/{adapter.go,trivy.go,conftest.go,…}`
  (12 adapters), `internal/cache/store.go`, `internal/alias/{osv.go,resolver.go}`,
  `internal/correlate/correlate.go`, `internal/report/metrics.go`, `crosswalk/{aws,azure,gcp,k8s}.yaml`,
  `Dockerfile.full`, `action.yml`, `.github/workflows/{ci,release,tag-major}.yml`, `.goreleaser.yaml`.
- Os marcadores **[IMPLEMENTADO v0.7.4]** / **[PARCIAL]** / **[ABERTO]** foram atribuídos por
  leitura do código as-is: por exemplo, `--metrics`/`--log-format` existem em `scan.go`; os caps de
  DoS existem em `adapter.go`/`scan.go`; o fan-out em `orchestrator.Run` **ainda não** tem teto de
  concorrência; `report.ParseFormat` **ainda** aceita só `sarif|json|xml`; `ci.yml` roda cobertura
  mas **não** `govulncheck`/`golangci-lint`; o `Dockerfile.full` **não** declara `USER`; o Checkov
  é instalado por `pip install` **sem** `--require-hashes`.
- "Esforço" é uma estimativa relativa de engenharia, sem considerar revisão/QA externos; serve para
  priorização, não para planejamento de sprint preciso.
- Assumi que o objetivo de produto permanece **CLI/Docker only** (sem painel, daemon, API REST,
  banco relacional ou IA), conforme README/DESIGN; por isso recomendações nessas direções foram
  tratadas como N/A ou Proposta futura externa. Essa fronteira segue inalterada da v0.2.3 à v0.7.4.
- Assumi que o público primário é **CI/CD** (gating por exit code, consumo de SARIF), o que pesa na
  priorização de estabilidade em runners pequenos, segurança da cadeia e UX de logs.
- Não executei os scanners nem o pipeline completo; as conclusões de performance (P1–P4) derivam de
  leitura de código (ex.: `cache.Store.Put` regravando snapshot completo a cada chamada; `Version`
  chamado no probe e em `Run`; resolução de alias sequencial em `Enrich`), não de profiling empírico.
- A ausência de cores hoje (U1) é observação de código (`printSummary`/`logf` usam texto puro, agora
  com `--log-format json` disponível); o item de cor/TTY segue preventivo para terminais legados.
- Nomes de flags propostos (`--max-concurrency`, `--require-scanners`, `--format table`,
  `--write-baseline`, `--no-color`) são sugestões; os definitivos devem seguir a convenção existente
  do `cobra` em `scan.go` (onde `--metrics`, `--log-format`, `--min-severity` etc. já vivem).

---

### Ver também

- [DESIGN.md](https://github.com/Martinez1991/quorum-sec-scan/blob/main/DESIGN.md) — modelo de dados, matriz de correlação (§6), matemática do
  consenso (§9), supply chain (§12), status de scanner (§14).
- [README.md](https://github.com/Martinez1991/quorum-sec-scan/blob/main/README.md) — uso, exit codes, baseline, distribuição assinada.
- [THIRD_PARTY_NOTICES.md](https://github.com/Martinez1991/quorum-sec-scan/blob/main/THIRD_PARTY_NOTICES.md) — inventário de licenças das ferramentas embutidas.
