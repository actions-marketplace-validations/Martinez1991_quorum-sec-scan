# Checklists

Este documento reúne **cinco checklists acionáveis** para o ciclo de vida do
Quorum (`quorum-sec-scan`, v0.7.4): Desenvolvimento, QA, Segurança,
Deploy/Release e Produção/Operação. Cada item é específico ao fluxo real do
projeto — uma ferramenta **CLI/Docker** de _consensus security scanning_ escrita
em Go 1.26, distribuída como imagens assinadas no GHCR e binários nativos via
GoReleaser. Os itens são verificáveis (com comando ou critério de aceite) e
ancorados no comportamento do código (`cmd/quorum`, `internal/*`) e dos
workflows (`.github/workflows/{ci,e2e,release,tag-major}.yml`, `action.yml`).

> Princípio que atravessa todos os checklists: **"false split > false merge"** e
> **"0 findings is not proof of safety"**. Um item só está "feito" quando você
> consegue _provar_ que os scanners rodaram (status `ran`) — não quando o
> relatório veio vazio.

Cross-links úteis: [Visão geral](01-visao-geral.md) ·
[Arquitetura](04-arquitetura.md) · [DevOps](11-devops.md) ·
[Infraestrutura](10-infraestrutura.md) ·
[Observabilidade](14-observabilidade.md) · [Roadmap](16-roadmap.md).

---

## Mapa do fluxo (onde cada checklist atua)

```mermaid
flowchart LR
    DEV["1. Desenvolvimento\n(branch + código + testes locais)"]
    PR["Pull Request → main"]
    CI["CI: ci.yml + e2e.yml\n(vet, test -race, cobertura, build, consenso real)"]
    QA["2. QA\n(verificação funcional + contract tests)"]
    SEC["3. Segurança\n(trust boundary, supply chain)"]
    MERGE["Merge em main"]
    TAG["Tag semver vX.Y.Z"]
    REL["4. Deploy/Release\nrelease.yml: imagens + binários\ncosign + SLSA + SBOM atestado"]
    OPS["5. Produção/Operação\nmount, socket, fail-on, baseline, verificação"]

    DEV --> PR --> CI
    CI --> QA
    CI --> SEC
    QA --> MERGE
    SEC --> MERGE
    MERGE --> TAG --> REL --> OPS
    OPS -. feedback / baseline triage .-> DEV
```

| Etapa real | Gatilho | Workflow / artefato | Checklist |
|------------|---------|---------------------|-----------|
| Código em branch | trabalho local | `make test/vet/build` | 1. Desenvolvimento |
| PR para `main` | `pull_request` | `ci.yml`, `e2e.yml` | 2. QA |
| Revisão da cadeia | PR / pré-release | `release.yml`, `action.yml`, `Dockerfile.full` | 3. Segurança |
| Tag `vX.Y.Z` | `push` de tag semver | `release.yml` (imagens+binários) | 4. Deploy/Release |
| Tag móvel `v0`/`v0.7` | `release` publicado | `tag-major.yml` (auto-avança) | 4. Deploy/Release |
| Uso em pipeline | `docker run` / action | imagem `:full`/`:slim` | 5. Produção/Operação |

---

## 1. Checklist de Desenvolvimento

Objetivo: garantir que uma mudança é fiel à arquitetura do Quorum, passa nos
gates locais antes do PR e respeita os contratos dos adapters. Reproduz
localmente o que `ci.yml` exige.

### 1.1 Setup e branch

- [ ] Go **1.26+** instalado (`go version`) — é a versão fixada em
      `ci.yml`, `e2e.yml` e `release.yml`.
- [ ] Trabalho feito em **branch a partir de `main`** (nunca commit direto em
      `main`); fluxo é sempre via PR.
- [ ] Scanners OSS necessários no `PATH` para teste manual end-to-end, ou uso da
      imagem `:full`. São **12 adapters** registrados
      (`internal/adapter/*.go`, via `init()`/`Register`):
  - [ ] VULN/SCA: `trivy`, `grype`.
  - [ ] MISCONFIG/IaC: `trivy`, `checkov`, `kics`, `terrascan`, `tfsec`,
        `regula` (+ `conftest` para policy-as-code).
  - [ ] K8S_POSTURE: `kubescape`, `polaris`, `kube-score`.
  - [ ] IMG_HARDENING: `dockle`.
  - [ ] SECRET: `trivy` (com redaction do `Match`).
  - Ausentes são reportados como `unavailable`, **não** quebram o build.

### 1.2 Aderência à arquitetura (as-is)

- [ ] Mudança respeita os limites de pacote: `cmd/quorum` (CLI cobra) vs.
      `internal/{adapter,orchestrator,correlate,consensus,alias,cache,crosswalk,filter,model,purl,report,severity}`.
- [ ] Nada introduz dependência de **frontend web, banco relacional, API REST
      ou IA/LLM** — fora do escopo do produto (CLI/Docker only).
- [ ] Nova saída/normalização converge para o modelo canônico
      `model.Finding` (não vaza formato cru de scanner para fora do adapter).
- [ ] Se a mudança afeta correlação, o `correlationKey` permanece
      **determinístico por tipo** (VULN/MISCONFIG/K8S_POSTURE/etc — `DESIGN §6`) e
      o princípio **false split > false merge** é mantido (na dúvida, isola e marca
      `unmapped`).
- [ ] Segredo/`Match` do Trivy é **redigido** antes de sair do adapter (não
      vazar credencial no relatório).

### 1.3 Adapters (quando aplicável)

- [ ] Adapter implementa a interface completa `Adapter`:
      `Name` / `Version` / `Supports` / `Capabilities` / `Run`.
- [ ] Existe **contract test** contra fixture versionada em
      `internal/adapter/testdata` (uma mudança de formato deve quebrar o teste
      antes de quebrar produção).
- [ ] `Version(ctx)` é leve o suficiente para o **probe de 60s**
      (`Options.ProbeTime`) e distingue corretamente ausência vs. lentidão.
- [ ] `Supports(target)` reflete os alvos reais do scanner (ex.: `grype` não
      suporta `k8s`; `dockle`/`kube-score` são single-target; `trivy` suporta os
      três tipos).
- [ ] Passthrough respeitado: o adapter anexa `extraArgs(<name>)` (lido de
      `QUORUM_<NAME>_ARGS`) aos seus argumentos, sem quebrar o parse de saída.
- [ ] Buffer de stdout limitado por `QUORUM_MAX_OUTPUT_BYTES` (default
      **512 MiB**) — saída acima disso é abortada com erro claro (anti-OOM).

### 1.4 Gates locais (espelham `ci.yml`)

- [ ] `make vet` (ou `go vet ./...`) sem apontamentos.
- [ ] `make test` / `go test -race ./...` verde (unit + contract tests);
      cobertura reportada no CI.
- [ ] `make build` / `go build -trimpath -o dist/quorum ./cmd/quorum` compila.
- [ ] Smoke: `./dist/quorum list-scanners` lista os 12 adapters registrados.
- [ ] Teste funcional manual: `./dist/quorum scan <alvo> --format json` produz
      relatório e o resumo no stderr mostra status por scanner.

### 1.5 Higiene de PR

- [ ] Crosswalk novo/alterado em `crosswalk/*.yaml` segue o schema e o hub por
      família de nuvem/plataforma:
  - [ ] `aws.yaml` / `azure.yaml` / `gcp.yaml` — hub **AVD** (S3/IAM/EBS/SG/RDS/
        KMS/CloudTrail/VPC-flow-logs; Azure Storage/Key Vault; GCP bucket/
        firewall/SQL).
  - [ ] `k8s.yaml` — hub **C-#### (kubescape)** correlacionando `kubescape` ×
        `polaris` × `kube-score` (privilege-escalation, privileged, non-root,
        cpu/mem limits, probes, read-only-fs, linux-hardening, automount-SA,
        network-policy, host-network, host-PID/IPC, capabilities, secrets).
  - Regra sem mapeamento **não é "chutada"** (fica `unmapped`); crosswalk é
    **derivado de output real** (favorece false split sobre false merge).
- [ ] Mudança em `./policy` (Rego) para `conftest` acompanha teste — `conftest`
      **não tem regras próprias**, avalia SEU Rego (default `./policy`).
- [ ] Documentação atualizada quando o comportamento muda (`README.md`,
      `README.pt-BR.md`, `DESIGN.md`, este `docs/` e as docs publicadas no
      GitHub Pages via MkDocs Material).
- [ ] PR aberto contra `main`; aguarda `ci.yml` **e** `e2e.yml` verdes.

---

## 2. Checklist de QA

Objetivo: validar comportamento observável do Quorum — consenso real,
exit codes, formatos e transparência de status — não apenas "passou nos
unit tests". Ancora-se no `e2e.yml`, que roda scanners **reais** (não fixtures).

### 2.1 Suíte automatizada (PR)

- [ ] `ci.yml` verde: vet + `go test -race ./...` + cobertura + build + smoke.
- [ ] `e2e.yml` verde nos cenários de consenso:
  - [ ] **IaC/MISCONFIG** (Trivy + Checkov/KICS/tfsec/terrascan/regula sobre
        `examples/terraform`) com `summary.multiDetected >= 1`.
  - [ ] **SCA/VULN** (Trivy + Grype sobre `alpine:3.10`) com
        `summary.multiDetected >= 1`.
  - [ ] **K8S_POSTURE** (kubescape × polaris × kube-score) correlacionando
        via `crosswalk/k8s.yaml`.
- [ ] Contract tests dos adapters cobrem o fixture atualizado da versão real da
      ferramenta.

### 2.2 Transparência de execução (status por scanner)

- [ ] Relatório expõe **status por scanner**:
      `ran | skipped | unavailable | error | timeout`.
- [ ] Cenário "ferramenta ausente" produz `unavailable` e **não** falha o scan.
- [ ] Cenário "timeout por scanner" (`--timeout` curto) produz status `timeout`
      e mensagem de erro associada, não `ran`.
- [ ] `conftest` sem políticas em `./policy` reporta **`error`** (esperado —
      policy-as-code é opt-in), não `ran` com 0 findings.
- [ ] Validar manualmente que **"0 findings"** vem acompanhado dos status — um 0
      com tudo `ran` é diferente de 0 com tudo `unavailable`.

### 2.3 Exit codes (gate)

| Cenário de teste | Comando | Exit esperado |
|------------------|---------|---------------|
| Sem `--fail-on`, ou nada atinge o limiar | `scan … ` | `0` |
| Finding ≥ `--fail-on` | `scan … --fail-on high` | `1` |
| Erro de uso / runtime | `scan` sem alvo, `--type` inválido, `--log-format` inválido | `2` |

- [ ] `0` quando nenhum finding atinge `--fail-on` (ou flag ausente).
- [ ] `1` quando há finding com severidade ≥ `--fail-on` (gate dispara, log
      `gate: found … >= --fail-on … → exit 1`).
- [ ] `2` em erro de uso/runtime (ex.: `--fail-on` inválido, `--format`
      inválido, `--log-format` diferente de `text|json`, baseline inexistente
      passado explicitamente via `--baseline`, alvo iniciando com `-` recusado,
      target acima de `QUORUM_MAX_TARGET_BYTES`).

### 2.4 Formatos de saída e telemetria

- [ ] **SARIF** (default): contém `partialFingerprints["quorum/v1"]` =
      `sha256(correlationKey)` e `properties.detectedBy/detectionCount/confidence`.
- [ ] **JSON**: campo `fingerprint`, `summary.multiDetected`, `scanners[]` com
      status e contagem, rollup de severidade.
- [ ] **XML**: mesma estrutura serializada (pipelines legados/JUnit-like).
- [ ] `--output/-o` grava em arquivo: caminho passa por `filepath.Clean`, cria
      diretório pai se necessário e escreve com **perm `0600`** (relatório pode
      conter detalhe sensível); sem `-o` escreve em stdout.
- [ ] `--metrics <arquivo>` grava métricas em **formato texto Prometheus**
      (textfile collector), perm `0644` (contagens não-sensíveis).
- [ ] `--log-format text|json` controla o log de progresso no stderr
      (`json` emite `{ts,level,msg}`).

### 2.5 Severidade, baseline e min-severity

- [ ] `--min-severity` remove findings abaixo do limiar do relatório **e** do
      gating; supressões são logadas
      (`filtered: … below min-severity <sev>`).
- [ ] `--baseline`/`.quorumignore` suprime por `fingerprint` **ou**
      `correlationKey`; supressões são **sempre logadas** (nunca descartadas em
      silêncio; log traz contagem de entradas e de itens suprimidos).
- [ ] Linha de comentário (`#`) e linhas em branco no `.quorumignore` são
      ignoradas corretamente.

### 2.6 Resolução de alias

- [ ] Com rede: `CVE-…` (Trivy) e `GHSA-…` (Grype) do mesmo bug correlacionam
      (alias local → cache `~/.cache/quorum/aliases.json` → OSV.dev, CVE
      preferido). O id da OSV é **validado** e passa por `url.PathEscape`.
- [ ] `--offline`: nenhuma chamada a OSV; degradação graciosa (usa aliases
      locais + cache).
- [ ] Falha de rede simulada não derruba o scan (degradação graciosa).
- [ ] Cache de alias gravado com perm `0600` e carrega `schemaVersion`
      compatível (arquivo corrompido/versão antiga é ignorado, não quebra).

---

## 3. Checklist de Segurança

Objetivo: tratar a própria cadeia do Quorum como _trust boundary_ e validar as
garantias de supply chain (`DESIGN §12`). Cobre tanto o que o Quorum produz
quanto o que ele consome (binários de scanners empacotados).

### 3.1 Cadeia de suprimentos do release

- [ ] Imagens são **assinadas keyless com cosign** (OIDC), sobre o **digest do
      manifest**, com **retry** — verificar antes de usar:
  ```bash
  cosign verify ghcr.io/martinez1991/quorum-sec-scan:slim \
    --certificate-identity-regexp \
      "https://github.com/Martinez1991/quorum-sec-scan/.github/workflows/release.yml@.*" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```
- [ ] **Atestação SLSA build-provenance** presente e verificável (imagem):
  ```bash
  gh attestation verify oci://ghcr.io/martinez1991/quorum-sec-scan:full \
    --repo Martinez1991/quorum-sec-scan
  ```
- [ ] **SBOM SPDX atestada** (`actions/attest-sbom`, via syft) verificável — em
      adição à atestação `sbom: true` do BuildKit:
  ```bash
  gh attestation verify oci://ghcr.io/martinez1991/quorum-sec-scan:full \
    --repo Martinez1991/quorum-sec-scan --predicate-type https://spdx.dev/Document
  ```
- [ ] Binários nativos: `checksums.txt` + assinatura cosign
      (`cosign verify-blob`) + atestação SLSA por `subject-checksums`
      (`gh attestation verify quorum_<ver>_<os>_<arch>.tar.gz --repo …`) + SBOM
      SPDX por-binário (GoReleaser/syft).
- [ ] O próprio `release.yml` **re-verifica** a atestação (imagem e binário)
      como step do release, com retry — um release com atestação quebrada deve
      falhar.

### 3.2 Permissões e identidade do CI

- [ ] `release.yml` mantém `permissions` mínimas:
      `contents: read` (job `images`), `packages: write`,
      `id-token: write` (cosign keyless), `attestations: write` (SLSA + SBOM).
- [ ] Job `binaries` usa `contents: write` apenas para criar o release
      (mais `id-token`/`attestations: write`).
- [ ] Trigger de release **restrito a tags semver** `v[0-9]+.[0-9]+.[0-9]+` —
      tags móveis (`v0`, `v0.7`, usadas para pin do action) **não** disparam
      build; elas são avançadas por `tag-major.yml` no evento `release`.

### 3.3 GitHub Action composite (`action.yml`)

- [ ] Por padrão `verify: "true"` → cosign-verifica a imagem `:full` **antes**
      de rodá-la (instala cosign se ausente).
- [ ] Em produção, `image` é fixada por `@sha256:<digest>` (não tag móvel) e o
      action é pinado por `@<sha>`.
- [ ] `docker-socket` revisado: para `type: image` o socket
      `/var/run/docker.sock` é **auto-montado** (evita falso-zero ao escanear
      imagem local recém-buildada); `off` desliga mesmo em image, `true` força
      em outros tipos. Sem o socket, um scan de imagem local emite **warning**.
- [ ] Inputs de passthrough (`trivy-args`, `grype-args`, `checkov-args`,
      `kics-args`, `dockle-args`, `kubescape-args`) revisados — podem carregar
      **segredos** (ex.: `checkov --bc-api-key` para Prisma/Bridgecrew) e por
      isso **não** são ecoados no log.
- [ ] Inputs sensíveis (`baseline`, `crosswalk`, `offline`) revisados quanto a
      impacto de segurança (ex.: baseline não está suprimindo risco real).

### 3.4 Binários de scanners empacotados (imagem `:full`)

- [ ] Reconhecido que os binários OSS empacotados **fazem parte do trust
      boundary** do consumidor (`THIRD_PARTY_NOTICES.md` lista as licenças).
- [ ] Bases da imagem **pinadas por `@sha256`**; downloads de scanners
      (`kubescape`, `tfsec`, `terrascan`, `regula`, `conftest`) **verificados por
      checksum** no `Dockerfile.full`.
- [ ] DB do Grype **pré-cacheado** na `:full`, de fonte confiável (Anchore),
      buildado com `GRYPE_DB_VALIDATE_AGE=false` (não expira em runners sem
      egress) — a versão acompanha o schema suportado.

### 3.5 Comportamento seguro por padrão (hardening)

- [ ] `--offline` disponível para ambientes sem egress (desliga OSV).
- [ ] Argument injection barrado: alvo iniciando com `-` é **recusado**
      (usar `./-nome`).
- [ ] Caps de DoS ativos: `QUORUM_MAX_OUTPUT_BYTES` (512 MiB) e
      `QUORUM_MAX_TARGET_BYTES` (20 GiB) — override/disable por env.
- [ ] `--output` normalizado (`filepath.Clean`) e escrito com perm `0600`;
      métricas com `0644`.
- [ ] Supressões (`--baseline`, `--min-severity`) são auditáveis: sempre logadas;
      revisão garante que nenhuma entrada está mascarando finding ativo.
- [ ] Cache de alias (`~/.cache/quorum/aliases.json`, perm `0600`, com
      `schemaVersion`) tratado como dado não confiável/derivado (pode ser apagado
      sem perda de correção).
- [ ] Segredo do Trivy (`Match`) **redigido** — o relatório não vaza credencial.
- [ ] Falsos negativos por **mount malformado** são prevenidos (ver
      checklist 5.1) — um `/work` vazio reporta 0 findings.

---

## 4. Checklist de Deploy/Release

Objetivo: executar um release reprodutível e assinado. O release é disparado por
**push de uma tag semver** `vX.Y.Z`; o `release.yml` constrói/publica imagens
(`:full`, `:slim`) e binários (GoReleaser), assina e atesta tudo (cosign + SLSA +
SBOM SPDX).

### 4.1 Pré-tag

- [ ] `main` está verde (`ci.yml` + `e2e.yml`) no commit a ser taggeado.
- [ ] Versão escolhida segue **semver estrito** `vX.Y.Z` (ex.: `v0.7.4`) — o
      `release.yml` só dispara para `v[0-9]+.[0-9]+.[0-9]+`.
- [ ] CHANGELOG/notas conferidos; GoReleaser tem **histórico completo**
      (`fetch-depth: 0`) para gerar o changelog.
- [ ] Crosswalk empacotado revisado (`crosswalk/{aws,azure,gcp,k8s}.yaml`) — vai
      bundled em `/opt/quorum/crosswalk` nas imagens e nos binários.
- [ ] Políticas Rego em `./policy` (se houver) revisadas — vão junto para uso do
      `conftest`.

### 4.2 Disparo do release

- [ ] Tag criada e enviada:
  ```bash
  git tag v0.7.4
  git push origin v0.7.4
  ```
- [ ] Workflow `release.yml` iniciou para a tag (não para uma tag móvel).

### 4.3 Imagens (job `images`)

- [ ] **`:full`** publicada em `linux/amd64` com tags
      `:full`, `:<version>`, `:<version>-full`, `:latest` (todos os 12 scanners
      empacotados; DB do Grype pré-cacheado).
- [ ] **`:slim`** publicada em `linux/amd64,linux/arm64` com tags
      `:slim`, `:<version>-slim` (apenas orquestrador).
- [ ] `provenance: true` e `sbom: true` no build-push (BuildKit).
- [ ] `cosign sign` (com retry) aplicado ao **digest do manifest** (cobre todas
      as tags que apontam para ele).
- [ ] `actions/attest-build-provenance` gerou e enviou a atestação SLSA ao GHCR.
- [ ] `actions/attest-sbom` gerou e enviou a **SBOM SPDX atestada** (syft →
      `sbom.spdx.json`).
- [ ] Step **"Verify provenance attestation"** passou (re-verificação fim a fim,
      com retry).

### 4.4 Binários (job `binaries`, só em tag)

- [ ] GoReleaser publicou archives por OS/arch + `checksums.txt` + assinatura
      cosign, com SBOMs SPDX por-binário (syft).
- [ ] Atestação SLSA por `subject-checksums: dist/checksums.txt` gerada.
- [ ] Step de verificação ("spot-check" de um artefato) passou (com retry).

### 4.5 GitHub Action / tag móvel

- [ ] Tag móvel `v0` (e `v0.7`) **auto-avançada** por `tag-major.yml` no evento
      `release` — pin do action `uses: Martinez1991/quorum-sec-scan@v0`.
- [ ] Mover `v0`/`v0.7` **não** dispara um novo build de release (trigger é
      restrito a semver).

### 4.6 Validação pós-publicação (do lado do consumidor)

- [ ] `cosign verify` da imagem recém-publicada OK (ver 3.1).
- [ ] `gh attestation verify` da imagem (provenance **e** SBOM) e de um binário OK.
- [ ] `docker run --rm … :full list-scanners` lista os 12 scanners empacotados.
- [ ] Smoke real: scan de um alvo conhecido produz consenso (`detectionCount > 1`
      em pelo menos um finding).

```mermaid
sequenceDiagram
    participant Dev
    participant GH as GitHub (tag vX.Y.Z)
    participant REL as release.yml
    participant GHCR
    participant Sigstore as Sigstore/OIDC

    Dev->>GH: git push origin vX.Y.Z
    GH->>REL: trigger (semver only)
    REL->>GHCR: build & push :full / :slim (+SBOM/provenance BuildKit)
    REL->>Sigstore: cosign sign (digest, keyless, retry)
    REL->>GHCR: attest SLSA build-provenance
    REL->>GHCR: attest SBOM SPDX (syft)
    REL->>GHCR: gh attestation verify (re-check, retry) ✓
    REL->>GH: GoReleaser release (binários + checksums + sig + SBOM)
    GH->>GH: tag-major.yml avança v0 / v0.7
```

---

## 5. Checklist de Produção/Operação

Objetivo: rodar o Quorum corretamente em pipelines, evitar o falso negativo
clássico (mount errado / socket ausente) e operar o gate com confiança.
Aplica-se a `docker run` direto, ao `container:`/CI, e à action composite.

### 5.1 Mount correto e socket Docker (o erro nº 1)

- [ ] Fonte montada em **`/work`** com o **dois-pontos** do separador
      `host:container` correto:
  - [ ] Linux/macOS: `-v "$PWD:/work"`
  - [ ] PowerShell: `-v "${PWD}:/work"`
  - [ ] cmd.exe: `-v "%cd%:/work"`
- [ ] **Não** usar mount malformado tipo `-v "%cd%/work"` (sem `:`), que monta
      `/work` vazio → reporta **0 findings** para tudo (falso negativo).
- [ ] Workdir do container coerente (`-w /work`) quando o alvo é `.`.
- [ ] **Scan de imagem local** (`--type image` de uma imagem recém-buildada):
      montar o socket do daemon do host, senão a imagem é invisível de dentro do
      container → falso-zero:
  - [ ] `docker run`: `-v /var/run/docker.sock:/var/run/docker.sock`.
  - [ ] Action: auto-montado para `type: image` (opt-out `docker-socket: "off"`,
        force com `"true"`).
- [ ] Validação anti-falso-negativo: confirmar no resumo que scanners estão
      `ran` (não `unavailable`) e que o número de arquivos analisados faz
      sentido.

### 5.2 Verificação antes de executar

- [ ] Imagem **cosign-verificada** antes do uso (ou `verify: true` na action) —
      ver 3.1.
- [ ] **SLSA + SBOM** verificadas quando a política exige (`gh attestation
      verify` para provenance e para SBOM SPDX).
- [ ] Em produção, imagem pinada por `@sha256:<digest>` e action por `@<sha>`.

### 5.3 Configuração do scan

- [ ] `--type` correto (`image|repo|k8s`) ou confirmado que a inferência
      (path existente → `repo`, senão `image`) acerta o alvo.
- [ ] `--scanners` define o pool desejado (ou omitido para todos que suportam o
      alvo) — lembrar que `grype` não faz `k8s` e `dockle`/`kube-score` são
      single-target.
- [ ] `--crosswalk`: usando o bundled `/opt/quorum/crosswalk` (auto-detectado na
      imagem quando `./crosswalk` ausente) ou apontando mapeamentos próprios; log
      inicial mostra `crosswalk=N rules (<dir>)`.
- [ ] `conftest`: políticas Rego em `./policy` (ou
      `QUORUM_CONFTEST_ARGS="--policy <dir>"`) — sem elas o scanner fica
      `error`, o que é esperado.
- [ ] Passthrough por scanner via `QUORUM_<SCANNER>_ARGS` quando precisar ampliar
      cobertura ou destravar políticas
      (ex.: `QUORUM_CHECKOV_ARGS="--bc-api-key <key> …"`). Tratar como
      **segredo** (não ecoar).
- [ ] `--timeout` por scanner adequado ao runner (default `5m`); se houver
      `unavailable` por probe (60s) lento/OOM, **aumentar memória** do container
      ou reduzir `--scanners`.
- [ ] Caps de DoS ajustados se necessário: `QUORUM_MAX_OUTPUT_BYTES` (512 MiB),
      `QUORUM_MAX_TARGET_BYTES` (20 GiB).

### 5.4 Gate de build

- [ ] `--fail-on <sev>` definido conforme política (gate dispara exit `1`).
- [ ] Pipeline trata os exit codes corretamente: `0` ok · `1` gate · `2` erro
      (não confundir `1` com `2`).
- [ ] `--min-severity` usado para reduzir ruído sem mascarar o gate (revisar que
      o limiar não esconde a severidade de `--fail-on`).

### 5.5 Baseline e triagem contínua

- [ ] `.quorumignore` versionado, com **um fingerprint/correlationKey por
      linha** e comentário de justificativa + data de revisão.
- [ ] Fingerprints copiados do próprio relatório
      (`partialFingerprints["quorum/v1"]` no SARIF / `fingerprint` no JSON).
- [ ] Supressões revisadas periodicamente (toda supressão é logada — auditar o
      log do CI).

### 5.6 Integração, artefatos e telemetria

- [ ] SARIF publicado para GitHub code scanning / DefectDojo (dedupe grátis via
      `partialFingerprints`).
- [ ] Relatório (`-o quorum.sarif`/`.json`/`.xml`, perm `0600`) salvo como
      artefato do pipeline (sempre, inclusive em falha de gate).
- [ ] `--metrics <arquivo>` exportado para o **textfile collector do
      Prometheus** quando houver observabilidade (contagens por scanner/severidade).
- [ ] `--log-format json` habilitado quando o agregador de logs consome NDJSON.
- [ ] Ambiente sem egress: `--offline` ativado (desliga OSV; consenso de alias
      cai para cache local). DB do Grype na `:full` não expira.

### 5.7 Operação e diagnóstico

- [ ] Resumo do stderr (`── quorum summary ──`) inspecionado: status por
      scanner, contagem multi-detected, severidades, `elapsed`.
- [ ] Status `unavailable`/`timeout`/`error` tratados como sinal — não como
      "limpo". Lembrar: **"0 findings is not proof of safety"**.
- [ ] Em OOM (`version probe killed`/`signal: killed` ou output acima do cap):
      aumentar limite de memória do container ou o cap.
- [ ] `quorum list-scanners` usado para confirmar quais dos 12 adapters estão
      registrados/empacotados na imagem em uso.

---

## Premissas

- **Versão de referência:** documentação escrita para o Quorum **v0.7.4**
  (revisão 2026-07-04), com base no estado atual do repositório (`README.md`,
  `DESIGN.md`, `cmd/quorum/{root,scan}.go`, `internal/adapter/*.go`,
  `internal/orchestrator/orchestrator.go`,
  `.github/workflows/{ci,e2e,release,tag-major}.yml`, `action.yml`,
  `Dockerfile.full`, `.goreleaser.yaml`, `crosswalk/*.yaml`). Itens marcados como
  comportamento (exit codes, status, flags, env) refletem o código **as-is**.
- **Escopo do produto:** assume-se CLI/Docker only. Itens de checklist que em
  templates enterprise tratariam de frontend web, banco relacional, API REST ou
  IA/LLM são **N/A** por design e foram deliberadamente omitidos (não há
  superfície correspondente no código).
- **Owner/repo:** os comandos de verificação usam
  `ghcr.io/martinez1991/quorum-sec-scan` e
  `Martinez1991/quorum-sec-scan`, conforme `README.md`/`action.yml`/`release.yml`.
  Em forks, ajustar owner/identidade do certificado cosign.
- **Ambiente de produção típico:** assume-se execução em pipeline CI/CD
  (GitHub Actions, GitLab CI ou `docker run`), não em runtime de cluster — o
  Quorum não tem componente residente. Itens de "Produção/Operação" referem-se à
  operação do scanner em pipeline. RBAC via kubescape segue **single-engine**
  (precisa de contexto de cluster) e está documentado como tal.
- **Plataformas:** `:full` é `linux/amd64` apenas (binários de scanner são
  amd64); `:slim` cobre `amd64`+`arm64`. Checklists de mount/execução assumem um
  host capaz de rodar a imagem alvo (ex.: emulação para arm64).
- **Probe de versão:** o valor de 60s (`Options.ProbeTime`/`defaultProbeTime`) é
  tratado como fixo; se exposto via flag em versões futuras, o item 5.3 deve ser
  atualizado.
- **Versão no binário:** `main.version` tem default `0.1.0` sobrescrito em
  build-time via `-ldflags "-X main.version=…"` no release; a v0.7.4 aqui refere-se
  à versão publicada do produto, não a um literal hard-coded no código.
