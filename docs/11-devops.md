# 11 - DevOps

Esta seção descreve, de forma fiel ao código, como o **Quorum** (`quorum-sec-scan`, v0.7.4 — revisão 2026-07-04) é construído, testado, versionado e distribuído. O Quorum é uma ferramenta **CLI/Docker** de _consensus security scanning_ escrita em **Go 1.26**; não há serviço em execução contínua, frontend web, banco de dados ou API REST. Por isso, "DevOps" aqui significa essencialmente **engenharia de release**: um pipeline de Integração Contínua (CI) que prova que o consenso entre scanners realmente acontece e mede a cobertura de testes, e uma Entrega Contínua (CD) que publica **imagens Docker assinadas** e **binários nativos assinados**, ambos com **atestação de proveniência SLSA** e **SBOM SPDX atestada**, verificadas no próprio release. O artefato é imutável e versionado; "deploy" é publicar; "rollback" é re-apontar uma tag móvel para um digest anterior.

Todos os fatos abaixo derivam diretamente de:

- [`.github/workflows/ci.yml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/.github/workflows/ci.yml) — job `build-test` (com cobertura).
- [`.github/workflows/e2e.yml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/.github/workflows/e2e.yml) — job `consensus`.
- [`.github/workflows/release.yml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/.github/workflows/release.yml) — jobs `images` e `binaries`.
- [`.github/workflows/tag-major.yml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/.github/workflows/tag-major.yml) — job `move` (avança as tags móveis `v0`/`v0.2` a cada release semver).
- [`.github/workflows/docs.yml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/.github/workflows/docs.yml) — jobs `build`/`deploy` (site MkDocs Material no GitHub Pages).
- [`.goreleaser.yaml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/.goreleaser.yaml) — build de binários nativos.
- [`action.yml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/action.yml) — GitHub Action composite que envolve a imagem `:full`.

---

## 1. Visão geral

```mermaid
flowchart LR
  dev[Desenvolvedor] -->|branch de feature| pr[Pull Request]
  pr -->|on: pull_request| ci[ci.yml<br/>build-test + coverage]
  pr -->|on: pull_request| e2e[e2e.yml<br/>consensus]
  ci -->|verde| merge{merge em main}
  e2e -->|verde| merge
  merge -->|push: main| ci2[ci.yml + e2e.yml<br/>re-rodam em main]
  merge -->|push: main + docs/**| docs[docs.yml<br/>GitHub Pages]
  merge -->|tag semver vX.Y.Z| rel[release.yml]
  merge -->|tag semver vX.Y.Z| tm[tag-major.yml<br/>avanca v0 / v0.2]
  rel --> ghcr[(GHCR<br/>imagens :full/:slim)]
  rel --> ghrel[(GitHub Release<br/>binarios + checksums)]
  rel --> sig[cosign keyless + SLSA provenance + SBOM SPDX]
```

| Estágio | Workflow | Gatilho | O que prova / faz |
|---|---|---|---|
| Build, teste & cobertura | `ci.yml` | `push` em `main`, qualquer `pull_request` | Compila, `go vet`, `go test -race` com cobertura atômica, publica o resumo de cobertura, faz upload do `coverage.out`, build do binário, smoke (`list-scanners`) |
| Prova de consenso | `e2e.yml` | `push` em `main`, qualquer `pull_request`, `workflow_dispatch` | Roda scanners **reais** sobre alvos conhecidos e falha se nenhum finding for corroborado por dois engines |
| Documentação | `docs.yml` | `push` em `main` que toca `docs/**`, `mkdocs.yml` ou o próprio workflow; `workflow_dispatch` | Constrói o site MkDocs Material e publica no GitHub Pages |
| Release | `release.yml` | `push` de tag `v[0-9]+.[0-9]+.[0-9]+`, `workflow_dispatch` | Publica imagens e binários, assina (cosign keyless com retry), atesta e verifica proveniência SLSA + SBOM SPDX |
| Avanço de tags móveis | `tag-major.yml` | `push` de tag `v[0-9]+.[0-9]+.[0-9]+` | Reposiciona `v0` e `v0.2` para o mesmo commit da release (pin do Action) |

---

## 2. Integração Contínua (CI)

### 2.1 `ci.yml` — job `build-test`

Gatilho: `push` para `main` e **qualquer** `pull_request`. Runner: `ubuntu-latest`. Go `1.26` com cache habilitado.

Passos exatos:

| # | Passo | Comando | Falha se |
|---|---|---|---|
| 1 | Checkout | `actions/checkout@v4` | — |
| 2 | Setup Go | `actions/setup-go@v5` (`go-version: "1.26"`, `cache: true`) | — |
| 3 | Vet | `go vet ./...` | Erro estático/suspeito reportado pelo vet |
| 4 | Test (race + coverage) | `go test -race -covermode=atomic -coverprofile=coverage.out ./...` | Qualquer teste falha **ou** _data race_ detectado |
| 5 | Coverage summary | `go tool cover -func=coverage.out \| tail -1` (também escrito no `GITHUB_STEP_SUMMARY`) | — (informativo) |
| 6 | Upload coverage | `actions/upload-artifact@v4` (`name: coverage`, `path: coverage.out`, `if-no-files-found: warn`) | — |
| 7 | Build | `go build -trimpath -o dist/quorum ./cmd/quorum` | Falha de compilação |
| 8 | Smoke | `./dist/quorum list-scanners` | Binário não executa o comando básico |

Pontos relevantes:

- **`-race` é obrigatório.** O orquestrador faz _fan-out_ paralelo com goroutines (um scanner por goroutine), portanto o detector de corridas é a primeira linha de defesa contra regressões de concorrência.
- **Cobertura de testes no CI.** O `go test` roda com `-covermode=atomic -coverprofile=coverage.out`; o passo `Coverage summary` imprime a linha total (`go tool cover -func`) no log e no _step summary_, e o `coverage.out` é publicado como artefato para inspeção posterior. A cobertura é **observada** a cada push/PR (não há gate numérico que reprove o build).
- Os **contract tests** de cada adapter rodam contra fixtures em `internal/adapter/testdata` dentro do `go test ./...` — não exigem os scanners instalados, sendo determinísticos e rápidos. A cobertura atual abrange os 12 adapters (`trivy`, `grype`, `checkov`, `kics`, `dockle`, `kubescape`, `polaris`, `kube-score`, `terrascan`, `tfsec`, `regula`, `conftest`) mais os testes de dados reais (`realdata_test.go`).
- O passo **Smoke** garante que o binário sobe e que o registro de scanners (`list-scanners`) responde, sem depender de rede ou de scanners externos.

### 2.2 `e2e.yml` — job `consensus`

Este workflow é a prova viva do princípio do produto: _"0 findings is not proof of safety"_ e o consenso só vale com scanners **de verdade**, não fixtures. Gatilho: `push` para `main`, qualquer `pull_request` e `workflow_dispatch` (execução manual).

Sequência:

1. **Checkout** + **Setup Go 1.26** (com cache).
2. **Build do quorum** para `dist/quorum` e adição de `dist/` e `~/.local/bin` ao `GITHUB_PATH`.
3. **Instalação dos scanners** por download direto de releases (versões fixadas):
   - Trivy `0.71.2`, Grype `0.114.0` (comentário no workflow alerta que schemas antigos do DB de vulnerabilidades do Grype são aposentados pela Anchore), Checkov via `pipx install checkov`.
4. **Verificação dos scanners e pré-busca do DB**: `trivy --version`, `grype version`, `checkov --version`, `grype db update` (falha cedo se o DB não puder ser baixado), `docker pull alpine:3.10` (garante que ambos os engines resolvem a mesma imagem local) e `quorum list-scanners`.
5. **Consenso de IaC** (Trivy + Checkov sobre `examples/terraform`, `--type repo`, `--offline`): exige `summary.multiDetected >= 1`, senão emite `::error::no cross-engine IaC consensus reached` e falha.
6. **Consenso de SCA** (Trivy + Grype sobre `alpine:3.10`, `--type image`, `--offline`): mesma regra de `multiDetected >= 1`.
7. **Upload de relatórios** (`iac.json`, `sca.json`) como artefato, com `if: always()`.

> O `--offline` desliga as consultas de alias na OSV.dev, tornando o e2e determinístico e independente de variações de rede em relação à correlação por alias.

> **Nota sobre escopo do e2e.** O `consensus` prova cross-engine para **SCA** (Trivy + Grype) e **IaC** (Trivy + Checkov). O consenso de **MISCONFIG/IaC** e **K8S_POSTURE** entre os demais engines (kics, dockle, kubescape, polaris, kube-score, terrascan, tfsec, regula, conftest) é derivado em runtime via crosswalk (`crosswalk/*.yaml`); o e2e mantém o par mínimo determinístico que roda rápido no CI.

```mermaid
flowchart TD
  a[Build quorum] --> b[Instala trivy/grype/checkov<br/>versoes fixadas]
  b --> c[grype db update + docker pull alpine:3.10]
  c --> d[scan IaC: trivy+checkov]
  c --> e[scan SCA: trivy+grype]
  d --> f{multiDetected >= 1?}
  e --> g{multiDetected >= 1?}
  f -->|nao| x1[::error:: sem consenso IaC -> FALHA]
  g -->|nao| x2[::error:: sem consenso SCA -> FALHA]
  f -->|sim| h[upload iac.json/sca.json]
  g -->|sim| h
```

### 2.3 `docs.yml` — site MkDocs Material no GitHub Pages

A documentação (esta e as demais seções em `docs/`) é publicada como site estático no **GitHub Pages** via **MkDocs Material**.

- **Gatilho**: `push` para `main` que toque em `docs/**`, `mkdocs.yml` ou `.github/workflows/docs.yml`; ou `workflow_dispatch`. Mudanças que não tocam a documentação não reconstroem o site.
- **Permissões**: `contents: read`, `pages: write`, `id-token: write` (deploy OIDC do Pages).
- **Concorrência**: grupo `pages` com `cancel-in-progress: false` — permite uma publicação por vez, sem cancelar um deploy em andamento.
- **Job `build`**: `actions/checkout@v4` → `actions/setup-python@v5` (`python-version: "3.x"`) → `pip install "mkdocs-material==9.*"` → `mkdocs build --site-dir site` → `actions/configure-pages@v5` → `actions/upload-pages-artifact@v3` (`path: site`).
- **Job `deploy`** (`needs: build`): `actions/deploy-pages@v4`, no environment `github-pages`, expõe a URL publicada (`page_url`).

> O site é uma **projeção somente-leitura** de `docs/`. Não há build de aplicação nem estado de runtime — apenas HTML estático gerado a partir do Markdown.

---

## 3. Git flow e estratégia de branch

O fluxo é o **GitHub Flow** clássico, baseado em PR para `main`, com versionamento por **tag semver** e **tags móveis avançadas automaticamente**.

```mermaid
gitGraph
  commit id: "main"
  branch feature/xyz
  commit id: "trabalho"
  commit id: "mais trabalho"
  checkout main
  merge feature/xyz tag: "PR + CI verde"
  commit id: "v0.7.4" tag: "v0.7.4"
```

Regras práticas:

1. **`main` é a linha de release.** Todo trabalho acontece em branches de feature/fix (ex.: `ci/auto-advance-major-tag`, `docs/fix-site-links`, como visto no histórico recente).
2. **Toda mudança entra via Pull Request.** O PR aciona `ci.yml` (build-test + coverage) e `e2e.yml` (consensus). Ambos devem estar verdes antes do merge.
3. **Merge em `main`** re-roda `ci.yml` e `e2e.yml` no `push` para `main` (defesa em profundidade contra _race_ de merge) e, se `docs/**` mudou, dispara `docs.yml` para republicar o site.
4. **Release por tag semver.** Apenas tags no formato `v[0-9]+.[0-9]+.[0-9]+` (ex.: `v0.7.4`) disparam `release.yml`. Não há release automático por merge — a tag é o gesto explícito de publicação.
5. **Tags móveis `v0` (major) e `v0.2` (minor)** existem para fixar o GitHub Action: consumidores usam `uses: Martinez1991/quorum-sec-scan@v0`. Essas tags são **avançadas automaticamente** pelo `tag-major.yml` a cada release semver — não mais um passo manual. Tanto `release.yml` quanto `tag-major.yml` estão restritos a tags semver completas (`X.Y.Z`), então mover o ponteiro do Action **não** re-dispara build nem republica imagens.

### 3.1 `tag-major.yml` — avanço automático das tags móveis

```mermaid
flowchart LR
  t[push tag vX.Y.Z] --> j[job move]
  j --> chk[checkout fetch-depth: 0]
  chk --> calc["deriva major=vX e minor=vX.Y<br/>(strip do sufixo)"]
  calc --> mv["git tag -f -a vX / vX.Y -> mesmo commit"]
  mv --> push["git push -f origin vX e vX.Y"]
  push --> stop["nao re-dispara release.yml/tag-major.yml<br/>(escopo semver + push via GITHUB_TOKEN)"]
```

- **Gatilho**: `push` de tag `v[0-9]+.[0-9]+.[0-9]+`. **Permissão**: `contents: write`.
- **Lógica**: a partir de `github.ref_name` (ex.: `v0.7.4`) deriva `major` (`v0`) e `minor` (`v0.7`) e força ambas as tags anotadas para `github.sha` (`git tag -f -a` + `git push -f`), como `github-actions[bot]`.
- **Sem laço**: o gatilho aceita apenas tags semver completas, e pushes feitos com `GITHUB_TOKEN` não disparam novos workflows — por isso mover `v0`/`v0.2` não reconstrói imagens nem se re-invoca.

### Checklist de PR (recomendado)

- [ ] Branch criada a partir de `main` atualizada.
- [ ] `go vet ./...` e `go test -race ./...` passam localmente.
- [ ] Novos parsers de adapter têm contract test contra fixture em `internal/adapter/testdata`.
- [ ] Novas correlações de crosswalk (AWS/Azure/GCP/K8s) têm respaldo em output real de scanner (false split > false merge).
- [ ] CI (`build-test`) verde; cobertura observada no _step summary_.
- [ ] E2E (`consensus`) verde — o consenso real ainda ocorre.
- [ ] Se tocou `docs/**`/`mkdocs.yml`, confirmar build do site (`docs.yml`) verde.
- [ ] Mensagens de commit seguem prefixos convencionais (`fix:`, `feat:`, `ci:`, etc.); `docs:`/`test:`/`chore:` são filtrados do changelog (ver `.goreleaser.yaml`).

---

## 4. Entrega Contínua (CD) — `release.yml`

Gatilho de release: `push` de tag `v[0-9]+.[0-9]+.[0-9]+` ou `workflow_dispatch` (com input `version`, default `dev`).

Permissões do workflow (mínimo necessário):

| Permissão | Por quê |
|---|---|
| `contents: read` (job `images`) / `contents: write` (job `binaries`) | Ler o repo; criar release e subir assets de binários |
| `packages: write` | Push das imagens no GHCR |
| `id-token: write` | OIDC para assinatura **keyless** com cosign (Sigstore) |
| `attestations: write` | Atestação de **build-provenance SLSA** e de **SBOM SPDX** |

### 4.1 Job `images`

Matriz de variantes (`fail-fast: false`):

| Variante | Dockerfile | Plataformas | Conteúdo |
|---|---|---|---|
| `full` | `Dockerfile.full` | `linux/amd64` | Todos os scanners empacotados (binários dos scanners são amd64; grype DB pré-cacheado com `GRYPE_DB_VALIDATE_AGE=false`) |
| `slim` | `Dockerfile` | `linux/amd64`, `linux/arm64` | Apenas o orquestrador |

Resolução de tags (passo `meta`), com `image=ghcr.io/<owner>/<repo>` em minúsculas e `version` derivada de `GITHUB_REF_NAME` sem o prefixo `v`:

| Variante | Tags publicadas |
|---|---|
| `full` | `:full`, `:<version>`, `:<version>-full`, `:latest` |
| `slim` | `:slim`, `:<version>-slim` |

Pipeline do job:

1. **Checkout**.
2. **Resolve versão e nome da imagem** (passo `meta`, escreve `image`, `version`, `tags` em `GITHUB_OUTPUT`).
3. **QEMU** + **Buildx** (necessários para build multi-arch do `slim`).
4. **Login no GHCR** com `GITHUB_TOKEN`.
5. **Install cosign** (`sigstore/cosign-installer@v3`).
6. **Build & push** via `docker/build-push-action@v6` com `provenance: true`, `sbom: true`, cache GHA por escopo (`quorum-<variant>`, `mode=max`) e `build-args: VERSION=<version>`.
7. **Sign image (keyless) com retry**: `cosign sign --yes "${IMAGE}@${DIGEST}"` embrulhado em um helper `retry()` (4 tentativas, backoff `15s·i`). A assinatura keyless depende do endpoint OIDC do GitHub + Sigstore (Fulcio/Rekor), que ocasionalmente sofrem timeout em builds longos e podem expirar o token OIDC no meio da assinatura; cada tentativa re-busca um token fresco. Assina o **digest do manifesto** (multi-arch) uma vez, cobrindo todas as tags que apontam para ele.
8. **Attest SLSA build provenance**: `actions/attest-build-provenance@v2` gera atestação SLSA v1 (`subject-digest` = digest da imagem, `push-to-registry: true`), registrando _como_ a imagem foi construída (workflow, commit, runner).
9. **Verify provenance attestation (com retry)**: `gh attestation verify "oci://${IMAGE}@${DIGEST}" --repo ...` sob o mesmo `retry()` — re-verifica fim-a-fim (log de transparência Sigstore + identidade OIDC). Atestação quebrada **falha o release**.
10. **Generate image SBOM (syft)**: `anchore/sbom-action@v0` gera `sbom.spdx.json` (formato `spdx-json`) para a imagem pelo digest.
11. **Attest image SBOM**: `actions/attest-sbom@v2` emite atestação SPDX de primeira classe (verificável por `gh attestation verify`/`cosign`), com `push-to-registry: true`, **além** da atestação `sbom: true` do BuildKit no passo de build.
12. **Summary**: escreve variante, plataformas, digest e tags no `GITHUB_STEP_SUMMARY`.

### 4.2 Job `binaries`

Condição: `if: github.ref_type == 'tag'` (GoReleaser precisa da tag). Permissões adicionais: `contents: write`, `id-token: write`, `attestations: write`.

Pipeline:

1. **Checkout** com `fetch-depth: 0` (GoReleaser precisa do histórico completo para o changelog).
2. **Setup Go 1.26**.
3. **Install cosign**.
4. **Install syft** (`anchore/sbom-action/download-syft@v0`) — usado pelo GoReleaser para gerar os SBOMs dos arquivos.
5. **GoReleaser** (`goreleaser/goreleaser-action@v6`, `version: "~> v2"`, `args: release --clean`) — conforme [`.goreleaser.yaml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/.goreleaser.yaml):
   - Builds `CGO_ENABLED=0`, `-trimpath`, `ldflags -s -w -X main.version={{.Version}}`.
   - Matriz `goos: [linux, darwin, windows]` x `goarch: [amd64, arm64]`.
   - Archives `quorum_<version>_<os>_<arch>` (zip no Windows) incluindo `README.md`, `README.pt-BR.md`, `LICENSE` e o diretório `crosswalk/**` (empacota os crosswalks default — AWS/Azure/GCP/K8s).
   - **SBOM SPDX por archive** (`sboms`, `artifacts: archive`, via syft) — cada release traz um _bill of materials_ legível por máquina para os binários.
   - `checksums.txt` cobrindo todos os artefatos.
   - **Assinatura keyless** do arquivo de checksums via `cosign sign-blob` (gera `${artifact}.sig` e `${artifact}.pem`). Como o checksum fixa os hashes de todos os artefatos, a assinatura sobre ele cobre o release inteiro.
   - Cria o **GitHub Release** (`draft: false`, `prerelease: auto`) com changelog do GitHub (exclui `docs:`/`test:`/`chore:`).
6. **Attest SLSA build provenance for binaries**: `subject-checksums: dist/checksums.txt` — uma atestação cobrindo todos os artefatos listados.
7. **Verify binary provenance attestation (com retry)**: `gh attestation verify dist/quorum_*_linux_amd64.tar.gz --repo ...` sob o helper `retry()` (spot-check de um artefato).

```mermaid
flowchart TD
  tag[push tag vX.Y.Z] --> imgs[job: images]
  tag --> bins[job: binaries]

  subgraph images[job images — matriz full/slim]
    m1[meta: resolve tags] --> m2[buildx + qemu]
    m2 --> m3[build-push provenance+sbom]
    m3 --> m4[cosign sign digest + retry]
    m4 --> m5[attest SLSA provenance]
    m5 --> m6[gh attestation verify + retry]
    m6 --> m7[syft SBOM spdx-json]
    m7 --> m8[attest SBOM SPDX]
  end

  subgraph binaries[job binaries — GoReleaser]
    b1[goreleaser release --clean] --> b2[archives + SBOM + checksums.txt]
    b2 --> b3[cosign sign-blob checksums]
    b3 --> b4[GitHub Release]
    b4 --> b5[attest SLSA por checksums]
    b5 --> b6[gh attestation verify spot-check + retry]
  end

  m8 --> ok1[(GHCR: imagens assinadas + atestadas + SBOM)]
  b6 --> ok2[(GitHub Release: binarios assinados + atestados + SBOM)]
```

---

## 5. "Deploy" para um CLI/Docker

Não há ambiente de runtime gerenciado por este projeto. **Deploy = publicar artefatos imutáveis e verificáveis.** A unidade de implantação é o usuário ou pipeline consumidor que puxa a imagem ou baixa o binário.

| Conceito tradicional | Equivalente no Quorum |
|---|---|
| Servidor/ambiente de runtime | **N/A** — não há serviço persistente |
| Deploy | Publicar imagens no GHCR + Release de binários no GitHub |
| Versão imutável | Digest da imagem (`@sha256:...`) e tag semver |
| Integridade/origem | cosign keyless (OIDC) + atestação de proveniência SLSA + SBOM SPDX atestada |
| Configuração de runtime | Flags da CLI (`--type`, `--scanners`, `--fail-on`, `--metrics`, `--log-format`, ...), passthrough por scanner (`QUORUM_<SCANNER>_ARGS`) e mounts Docker |

### Como o consumidor verifica antes de usar

Imagem:

```bash
cosign verify ghcr.io/martinez1991/quorum-sec-scan:slim \
  --certificate-identity-regexp \
    "https://github.com/Martinez1991/quorum-sec-scan/.github/workflows/release.yml@.*" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

gh attestation verify oci://ghcr.io/martinez1991/quorum-sec-scan:slim \
  --repo Martinez1991/quorum-sec-scan
```

A própria [`action.yml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/action.yml) faz isso automaticamente: por padrão (`verify: true`) ela **cosign-verifica** `ghcr.io/martinez1991/quorum-sec-scan:full` (instalando o cosign se preciso) antes de executar a imagem via `docker run`. Em scans de imagem local (`type: image`) a Action **auto-monta** `/var/run/docker.sock` (input `docker-socket`), evitando falso-zero por imagem inacessível. Recomenda-se fixar a imagem por `@sha256:...` em produção (input `image`).

Binário (a partir de um release):

```bash
cosign verify-blob checksums.txt \
  --signature checksums.txt.sig \
  --certificate checksums.txt.pem \
  --certificate-identity-regexp \
    "https://github.com/Martinez1991/quorum-sec-scan/.github/workflows/release.yml@.*" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum -c checksums.txt
```

---

## 6. Rollback

Como os artefatos são imutáveis e versionados, rollback é uma operação de **re-apontamento/pin**, não de "desfazer um deploy".

### Para o consumidor (recomendado)

- **Pin por versão exata**: trocar `:latest`/`:full` por `:<versão-anterior>-full` (ex.: `:0.7.3-full`) ou, idealmente, pelo **digest** `@sha256:...` de uma release boa conhecida.
- **Action**: trocar `@v0` por uma tag fixa anterior (`@v0.7.3`), ou fixar `image:` no digest desejado.

| Cenário | Ação de rollback |
|---|---|
| Imagem nova com regressão | Repin para `:<versão-anterior>-full` ou digest anterior |
| Binário com bug | Baixar o asset da release anterior (assinada) |
| Action `@v0` instável | Pin `@vX.Y.Z` específico ou pin do `image:` por digest |

### Para o mantenedor

- **Re-tag da tag móvel**: mover `:full`/`:latest`/`:v0`/`:v0.2` de volta para o digest da release anterior. O cosign assina o **digest**, então a assinatura/atestação da release anterior permanece válida ao re-apontar a tag. Note que o `tag-major.yml` só avança `v0`/`v0.2` **para frente** no próximo release semver — um rollback dessas tags é uma intervenção manual do mantenedor.
- **Forward-fix preferível**: cortar uma nova tag semver (`vX.Y.Z+1`) com a correção é o caminho mais limpo, pois cada release é integralmente reconstruída, assinada e atestada — e o `tag-major.yml` re-alinha as tags móveis automaticamente.

> Por design, **não** se sobrescreve uma tag semver existente com conteúdo diferente. A tag semver é imutável; tags móveis (`full`, `latest`, `v0`, `v0.2`) é que se reposicionam.

### Checklist de rollback

- [ ] Identificar a última versão boa conhecida (tag semver + digest).
- [ ] Consumidores: repin para versão/digest anterior (ou `@vX.Y.Z` do Action).
- [ ] Mantenedor: se necessário, re-apontar tags móveis (`v0`/`v0.2`/`full`/`latest`) para o digest anterior.
- [ ] Confirmar `cosign verify` + `gh attestation verify` no artefato de destino.
- [ ] Abrir forward-fix e cortar nova tag semver assim que possível (o `tag-major.yml` re-alinha `v0`/`v0.2`).

---

## 7. Feature flags, Blue-Green e Canary

**N/A para o produto.** Estas técnicas pressupõem um serviço de longa duração com tráfego ao vivo que possa ser roteado, alternado ou gradualmente migrado. O Quorum é um processo **CLI/Docker efêmero**: executa, produz um relatório (SARIF/JSON/XML) e termina. Não há tráfego, não há réplicas em paralelo, não há estado de runtime para alternar.

| Técnica | Status | Justificativa |
|---|---|---|
| Feature flags | **N/A** | Comportamento é controlado por flags da CLI em tempo de invocação (`--scanners`, `--format`, `--fail-on`, `--offline`, `--metrics`, `--log-format`, ...) e por env de passthrough (`QUORUM_<SCANNER>_ARGS`); não há toggles dinâmicos de runtime |
| Blue-Green | **N/A** | Não há ambiente "live" com pool de tráfego para alternar |
| Canary | **N/A** (no produto) | Não há frota servindo requisições para liberar gradualmente |

### Como o CONSUMIDOR pode fazer canary de versões

Embora o produto não suporte canary internamente, o **pipeline consumidor** pode fazer canary de **versões do Quorum** com estratégias padrão de CI:

- **Pin escalonado**: a maioria dos repositórios fixa uma versão estável (digest/`@vX.Y.Z`); um repositório piloto adota a nova versão antes da adoção ampla.
- **Execução paralela não bloqueante**: rodar a versão nova em um job com `continue-on-error: true` lado a lado com a versão estável (gate), comparando o `summary` e o `exit-code` antes de promover.
- **`workflow_dispatch` / matriz de versões**: comparar relatórios de duas tags (estável vs. candidata) sobre o mesmo alvo e só então atualizar o pin.
- **Comparação de relatórios determinística**: usar `--offline` para reduzir variância de rede ao comparar `multiDetected`/`detectionCount` entre versões.

```mermaid
flowchart LR
  repoA[Repos em producao<br/>pin estavel @vX.Y.Z] --> use[Quorum estavel]
  repoP[Repo piloto / job canary] --> cand[Quorum candidata @vX.Y.Z+1]
  cand -->|compara summary/exit-code| dec{ok?}
  dec -->|sim| promote[promover pin para nova versao]
  dec -->|nao| keep[manter pin anterior]
```

> Feature flag de comportamento de scan = simplesmente escolher flags da CLI por invocação. Não há, nem é desejável, um sistema de flags dinâmico para um binário de uma execução só.

---

## 8. Resumo de gatilhos e responsabilidades

| Workflow | `pull_request` | `push: main` | tag `vX.Y.Z` | `workflow_dispatch` |
|---|:--:|:--:|:--:|:--:|
| `ci.yml` (build-test + coverage) | sim | sim | — | — |
| `e2e.yml` (consensus) | sim | sim | — | sim |
| `docs.yml` (GitHub Pages) | — | sim (paths `docs/**`, `mkdocs.yml`, o workflow) | — | sim |
| `release.yml` (images+binaries) | — | — | sim | sim |
| `tag-major.yml` (avança `v0`/`v0.2`) | — | — | sim | — |

| Artefato | Onde | Assinatura | Proveniência | SBOM | Multi-arch |
|---|---|---|---|---|---|
| Imagem `:full` | GHCR | cosign keyless (retry) | SLSA (verificada) | SPDX atestada (syft) + BuildKit | `linux/amd64` |
| Imagem `:slim` | GHCR | cosign keyless (retry) | SLSA (verificada) | SPDX atestada (syft) + BuildKit | `linux/amd64`, `linux/arm64` |
| Binários | GitHub Release | cosign sign-blob (sobre checksums) | SLSA (verificada) | SPDX por archive (syft) | linux/darwin/windows x amd64/arm64 |

---

## Premissas

1. **Conteúdo dos Dockerfiles não foi detalhado linha a linha.** As variantes `:full`/`:slim` e o conteúdo (scanners empacotados, grype DB pré-cacheado com `GRYPE_DB_VALIDATE_AGE=false`) baseiam-se nos comentários de `release.yml`, no `.goreleaser.yaml` e na descrição do produto; o passo de build em si (`docker/build-push-action@v6`) foi documentado a partir do workflow, não da análise interna de `Dockerfile`/`Dockerfile.full`.
2. **`secrets.GITHUB_TOKEN`** é o token padrão fornecido pelo GitHub Actions; assume-se que os escopos `packages: write`, `id-token: write`, `attestations: write` e `pages: write` estejam disponíveis no repositório (são declarados nos workflows).
3. **Branch protection / required checks**: o documento descreve o fluxo via PR para `main` como prática; não há arquivo de configuração de proteção de branch no repositório verificável aqui, então as regras de "checks obrigatórios" são recomendações alinhadas ao comportamento dos workflows. Do mesmo modo, a **cobertura** é observada (resumo + artefato) mas não há gate numérico que reprove o build.
4. **Comandos de verificação para o consumidor** (cosign/`gh attestation verify`) foram extrapolados dos comentários e dos passos de verificação presentes em `release.yml` e `action.yml`; o regexp de identidade usa o owner `Martinez1991`, conforme `action.yml`.
5. **`v0`/`v0.2` como tags móveis** do Action: o reposicionamento é **automatizado** pelo workflow `.github/workflows/tag-major.yml`, que roda a cada release semver e força `v0`/`v0.2` para o mesmo commit (`git tag -f -a` + `git push -f` como `github-actions[bot]`). Essas tags não re-disparam `release.yml`/`tag-major.yml` porque ambos estão restritos a tags semver completas e pushes via `GITHUB_TOKEN` não encadeiam novos workflows.
6. **GitHub Pages**: o `docs.yml` publica o site MkDocs Material; a habilitação do Pages com "Build and deployment → Source: GitHub Actions" é um pré-requisito de configuração do repositório (documentado no comentário do workflow) que não é verificável apenas pelos arquivos versionados.

---

Ver também: [README.md](https://github.com/Martinez1991/quorum-sec-scan/blob/main/README.md) · [README.pt-BR.md](https://github.com/Martinez1991/quorum-sec-scan/blob/main/README.pt-BR.md) · [DESIGN.md](https://github.com/Martinez1991/quorum-sec-scan/blob/main/DESIGN.md) (supply chain §12, status de scanner §14).
