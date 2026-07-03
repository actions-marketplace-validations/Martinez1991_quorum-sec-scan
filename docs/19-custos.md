# Custos

> Documento de referência de **custos** do **Quorum** (`quorum-sec-scan`), v0.7.4.
> Revisão: 2026-07-04. Escrito em pt-BR, padrão enterprise. Todos os valores monetários neste
> documento são **estimativas** baseadas em premissas explícitas (ver [Premissas](#premissas)),
> não em faturas reais. Verifique sempre o preço vigente do provedor.

O Quorum é uma ferramenta **CLI/Docker** de _consensus security scanning_. A consequência mais
importante para custos é arquitetural: **o Quorum não opera infraestrutura de runtime própria**.
Ele roda **no CI ou na estação do consumidor** e encerra o processo ao final da varredura. Logo,
o custo de _operar_ o produto é majoritariamente **transferido ao consumidor** (minutos do CI
dele), e o custo do **projeto Quorum** se concentra em **build, distribuição (supply chain) e
manutenção** — não em cloud de runtime.

Este documento estima os custos sob **dois cenários** — _mantenedor solo OSS_ e _time
dedicado_ — cobrindo: infra de build/distribuição (minutos de GitHub Actions, storage GHCR),
monitoramento (N/A hoje), licenciamento (OSS do Quorum e dos scanners), equipe, operação/
manutenção e escalabilidade. Componentes clássicos de custo de runtime (cloud, banco, APM) são
declarados **N/A** com justificativa, em consonância com
[10-infraestrutura.md](10-infraestrutura.md) e [14-observabilidade.md](14-observabilidade.md).

> **Mudança de escala desde a v0.2.3.** O Quorum saltou de **6 para 12 scanners** empacotados
> (trivy, grype, checkov, kics, dockle, kubescape, polaris, kube-score, terrascan, tfsec, regula
> e conftest). O efeito de custo é concentrado: a imagem **`:full` ficou maior** (mais binários +
> grype DB pré-cacheado) e há **mais dívida de manutenção recorrente** (mais pins e parsers). As
> premissas estruturais (CI efêmero, GHCR, sem runtime hospedado) **permanecem inalteradas**.

---

## 1. Modelo mental de custos

```mermaid
flowchart LR
    subgraph proj["CUSTO DO PROJETO QUORUM"]
        B["Build / CI<br/>(minutos GitHub Actions)"]
        D["Distribuição<br/>(storage GHCR + Releases)"]
        E["Equipe<br/>(manutenção, adapters, supply chain)"]
        L["Licenciamento<br/>(Apache-2.0, OSS dos scanners)"]
    end

    subgraph cons["CUSTO DO CONSUMIDOR (não do Quorum)"]
        R["Runtime no CI dele<br/>(minutos por varredura)"]
        P["Pull de imagem / download de binário"]
    end

    B --> D --> P
    E --> B
    P -.-> R
```

| Eixo de custo | Quem paga | Natureza | Magnitude relativa |
|---|---|---|---|
| **Build / CI** | Projeto Quorum | Variável (por push/PR/release) | Baixa–média |
| **Distribuição (storage)** | Projeto Quorum | Recorrente (armazenamento) | Baixa |
| **Equipe / manutenção** | Projeto Quorum | Recorrente (tempo humano) | **Dominante** |
| **Licenciamento** | — | **US$ 0** (tudo Apache-2.0) | Zero monetário |
| **Monitoramento de runtime** | — | **N/A** (sem serviço hospedado) | Zero |
| **Runtime da varredura** | **Consumidor** | Variável (CI dele) | Fora do escopo do projeto |

> Conclusão antecipada: o maior custo do Quorum **não é dinheiro de infra, é tempo de
> engenharia** (manutenção dos 12 adapters, supply chain e acompanhamento de versões de scanner).

---

## 2. Custo de runtime próprio — N/A

O projeto **não provisiona** nenhum recurso de operação contínua. Cada item abaixo é **US$ 0
para o projeto** porque não existe.

| Componente | Status | Justificativa técnica |
|---|---|---|
| Compute de cloud (VM/serverless) | **N/A — US$ 0** | Sem serviço hospedado; binário/imagem roda no ambiente do consumidor. |
| Kubernetes de runtime | **N/A — US$ 0** | Quorum é processo CLI de vida curta; ele _escaneia_ K8s, não _roda_ em K8s como produto. |
| Banco de dados relacional | **N/A — US$ 0** | Correlação/consenso em memória; único estado é cache local de aliases (`~/.cache/quorum/aliases.json`, perm `0600`). |
| API REST / gateway / LB / CDN / WAF | **N/A — US$ 0** | Sem superfície HTTP exposta. |
| APM / métricas / tracing hospedados | **N/A — US$ 0** | Sem serviço de longa duração; diagnóstico via `stderr`, status por scanner e, opcionalmente, arquivo Prometheus textfile local (`--metrics`, ver §4). |
| Chave de assinatura (HSM/KMS) | **N/A — US$ 0** | cosign **keyless** (OIDC do GitHub); nada para armazenar/rotacionar. |
| IA / LLM (API paga) | **N/A — US$ 0** | Não há IA no produto (ver [13-ia.md](13-ia.md)). |

> O custo de OSV.dev também é **US$ 0**: é um serviço público consultado sem credencial, com
> degradação graciosa e desligável via `--offline`.

---

## 3. Infra de build/distribuição (custo real do projeto)

A "infra" do Quorum é **GitHub Actions** (build efêmero) + **GHCR/GitHub Releases**
(distribuição). Em repositório **público OSS**, o GitHub oferece **Actions e armazenamento de
pacotes/artefatos gratuitos** dentro das políticas vigentes — portanto, no cenário OSS, o custo
monetário direto tende a **US$ 0**. As estimativas abaixo modelam o caso **privado/excedente**
(quando o repo é privado ou se ultrapassa cotas), para dar uma faixa de referência.

### 3.1 Minutos de GitHub Actions

Workflows reais do repositório:

| Workflow | Gatilho | Jobs / passos | Duração estimada* |
|---|---|---|---|
| [`ci.yml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/.github/workflows/ci.yml) | push em `main`, PRs | `go vet`, `go test -race` (cobertura), build, smoke | ~3–6 min |
| [`e2e.yml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/.github/workflows/e2e.yml) | push/PR, dispatch | instala scanners, `grype db update`, scans de consenso (IaC + K8s + SCA) | ~8–15 min |
| [`release.yml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/.github/workflows/release.yml) | tag semver `vX.Y.Z`, dispatch | matrix `full`/`slim` (Buildx+QEMU, cosign keyless, SLSA build-provenance, SBOM SPDX atestado) + GoReleaser (binários) | ~18–35 min |
| [`docs.yml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/.github/workflows/docs.yml) | push em docs (com `paths`) | build MkDocs Material + publish GitHub Pages | ~2–4 min |
| [`tag-major.yml`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/.github/workflows/tag-major.yml) | após release semver | avança a tag móvel `v0` | <1 min |

\* Estimativas de ordem de grandeza em runner `ubuntu-latest`. O `e2e.yml` e o `release.yml`
são mais caros porque baixam/verificam scanners, atualizam o grype DB e fazem build multi-arch
com QEMU (emulação arm64 é notoriamente lenta na `:slim`). Com **12 scanners** (antes 6), o
`e2e.yml` cresceu: instala/verifica mais binários por checksum e roda mais motores por varredura.

**Modelo de consumo mensal (estimativa, runner Linux):**

| Atividade | Eventos/mês (est.) | Min/evento (est.) | Min/mês (est.) |
|---|---:|---:|---:|
| CI em PRs/pushes | 60 | 5 | 300 |
| E2E (consenso, 12 scanners) | 40 | 11 | 440 |
| Release (tags semver + tag-major) | 2 | 28 | 56 |
| Docs (MkDocs, docs-only) | 20 | 3 | 60 |
| **Total** | — | — | **~856 min/mês** |

**Custo dos minutos (apenas se privado/excedente):**

| Cenário | Minutos/mês | Preço unit. Linux (est.) | Custo USD/mês (est.) | Custo BRL/mês (est.) |
|---|---:|---:|---:|---:|
| **OSS (repo público)** | ~856 | **US$ 0** (cota gratuita) | **US$ 0** | **R$ 0** |
| Privado, dentro da cota incluída | ~856 | coberto pelo plano | ~US$ 0 | ~R$ 0 |
| Privado, excedente (overage) | ~856 | ~US$ 0,008/min | ~US$ 6,8 | ~R$ 38 |
| Privado, time ativo (3× volume) | ~2.570 | ~US$ 0,008/min | ~US$ 21 | ~R$ 113 |

> Câmbio assumido: **US$ 1 ≈ R$ 5,50** (ver Premissas). Preço por minuto Linux ~US$ 0,008 é o
> preço de _overage_ típico do GitHub Actions; runners maiores/macOS/Windows custam múltiplos
> disso — o Quorum usa **apenas `ubuntu-latest`**, o mais barato.

**Alavancas de redução de custo de CI:**

- [x] Usar **somente `ubuntu-latest`** (já é o caso).
- [x] **Cache** do build Docker (`cache-from/cache-to: type=gha`) já configurado no `release.yml`.
- [x] **Cache** de módulos Go (`actions/setup-go ... cache: true`) já no `ci.yml`/`e2e.yml`.
- [x] grype DB **pré-cacheado** na imagem `:full` evita `db update` em runtime do consumidor.
- [x] Scanners empacotados **verificados por checksum/digest** (evita re-download em cada job de release).
- [x] `docs.yml` restrito por `paths` (não gasta minutos em mudanças não-docs).
- [ ] Restringir `e2e.yml` em PRs de docs-only via `paths-ignore` (gap — ver §9).
- [ ] Evitar build arm64 por QEMU quando possível (lento/caro) — considerar runner arm nativo.

### 3.2 Armazenamento (GHCR + Releases)

| Artefato | Onde | Tamanho est.* | Observação |
|---|---|---:|---|
| Imagem `:slim` (amd64+arm64) | GHCR | ~30–60 MB/arch | Só o binário + ca-certificates + crosswalks |
| Imagem `:full` (amd64) | GHCR | **~2–3 GB** | **12 scanners** + Python/Checkov venv + grype DB pré-cacheado |
| Binários nativos (6 alvos) | GitHub Releases | ~10–20 MB cada | linux/darwin/windows × amd64/arm64 (GoReleaser) |
| SBOMs por binário (`*.sbom.json`) | GitHub Releases | KB–MB | SPDX gerado pelo GoReleaser/syft |
| Assinaturas/atestações | GHCR/Releases | KB | cosign `.sig`/`.pem`, SLSA build-provenance, attest-sbom |

\* Estimativas qualitativas derivadas do conteúdo dos Dockerfiles; **não medidas** no repo. A
`:full` cresceu de ~1–2 GB (6 scanners, v0.2.3) para ~2–3 GB porque agora empacota **12 motores**
(inclui terrascan com políticas via `terrascan init`, regula, conftest, polaris, kube-score,
tfsec) além do runtime Python do Checkov.

A `:full` domina o storage. Cada release acrescenta uma nova tag versionada; sem política de
retenção, o histórico cresce linearmente — e cada tag agora é maior.

| Cenário | Storage acumulado est. (12 meses) | Custo USD/mês (est.) | Custo BRL/mês (est.) |
|---|---:|---:|---:|
| **OSS (repo público)** | dezenas de GB | **US$ 0** (incluído) | **R$ 0** |
| Privado, sem GC de tags antigas | ~50–90 GB | ~US$ 8–22 | ~R$ 44–121 |
| Privado, com GC (manter N últimas) | ~8–15 GB | ~US$ 2–4 | ~R$ 11–22 |

**Alavancas:**

- [ ] Política de **retenção/limpeza de versões antigas** no GHCR (gap — ver §9).
- [x] Pin por `@sha256` recomendado ao consumidor reduz dependência de muitas tags móveis.
- [x] A tag móvel `v0` (avançada por `tag-major.yml`) dá um alvo estável sem multiplicar tags.
- [x] Publicar `:full` **apenas** em releases (não em cada commit) — já é o caso.
- [x] Manter `:slim` como caminho **BYO-scanners** para quem não quer o peso da `:full`.

---

## 4. Monitoramento / observabilidade — N/A (hoje)

Não há **custo de monitoramento de runtime** porque não há runtime hospedado a monitorar (ver
[14-observabilidade.md](14-observabilidade.md)). A "observabilidade" do produto é:

| Item | Custo | Natureza |
|---|---|---|
| Logs em `stderr` + status por scanner (`ran/skipped/unavailable/error/timeout`) | **US$ 0** | Embutido; consumido pelo CI do usuário. `--log-format text\|json` para ingestão estruturada. |
| Relatório SARIF/JSON/XML como artefato | **US$ 0** | Gerado localmente |
| Métricas Prometheus (`--metrics <arquivo>`) | **US$ 0** | Textfile local; o consumidor decide se coleta via node-exporter/pushgateway (custo dele, não do Quorum) |
| APM/Datadog/Grafana/Prometheus hospedados | **N/A** | Sem serviço de longa duração no lado do projeto |

### Proposta futura (NÃO implementada)

Caso surja o **módulo runtime separado** mencionado em DESIGN §13 (Falco/Tetragon/OpenSCAP como
_produto à parte_), aí sim haveria custo de observabilidade contínua (coleta de stream, storage
de eventos, dashboards). **Fora do escopo do Quorum v0.7.x.**

---

## 5. Licenciamento

### 5.1 Licença do Quorum

| Item | Valor |
|---|---|
| Licença do projeto | **Apache License 2.0** (ver [`LICENSE`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/LICENSE)) |
| Custo de uso/redistribuição | **US$ 0** — permissiva, royalty-free, com grant de patentes |
| Obrigações | Manter avisos de copyright/licença; declarar modificações; (se houver) incluir `NOTICE` |

A Apache-2.0 **não impõe copyleft** sobre quem usa/integra o Quorum, e concede licença de
patente explícita (cláusula 3). Custo monetário de licenciamento do Quorum: **zero**.

### 5.2 Licenças dos scanners empacotados

O Quorum orquestra scanners OSS de terceiros. Cada um tem **sua própria licença**; o Quorum os
**invoca como processos externos** (via `os/exec`, ver [`internal/adapter/adapter.go`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/internal/adapter/adapter.go)) e
os **empacota** na imagem `:full`. As licenças abaixo estão **confirmadas** e documentadas em
[`THIRD_PARTY_NOTICES.md`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/THIRD_PARTY_NOTICES.md):
nas versões pinadas em [`Dockerfile.full`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/Dockerfile.full),
**todos os 12 scanners são Apache-2.0**.

| Scanner | Projeto/origem | Licença | Custo | Distribuído na `:full`? |
|---|---|---|---|---|
| **Trivy** | aquasecurity/trivy | Apache-2.0 | US$ 0 | Sim (imagem pinada por `@sha256`) |
| **Grype** | anchore/grype | Apache-2.0 | US$ 0 | Sim (instalador oficial, checksum) |
| **Syft** (suporte ao Grype) | anchore/syft | Apache-2.0 | US$ 0 | Sim (instalador oficial, checksum) |
| **Checkov** | bridgecrewio/checkov (Prisma) | Apache-2.0 | US$ 0 | Sim (`pip install` em venv isolado) |
| **KICS** | Checkmarx/kics | Apache-2.0 | US$ 0 | Sim (imagem pinada por `@sha256`) |
| **Dockle** | goodwithtech/dockle | Apache-2.0 | US$ 0 | Sim (tarball + checksum) |
| **Kubescape** | kubescape/kubescape (CNCF) | Apache-2.0 | US$ 0 | Sim (binário pinado por SHA256) |
| **Polaris** | FairwindsOps/polaris | Apache-2.0 | US$ 0 | Sim (tarball + checksum) |
| **kube-score** | zegl/kube-score | Apache-2.0 | US$ 0 | Sim (tarball + checksum) |
| **tfsec** | aquasecurity/tfsec | Apache-2.0 | US$ 0 | Sim (binário + checksum; emite AVD, correlaciona com Trivy) |
| **Terrascan** | tenable/terrascan | Apache-2.0 | US$ 0 | Sim (tarball + checksum; `terrascan init` offline) |
| **Regula** | fugue/regula | Apache-2.0 | US$ 0 | Sim (tarball + checksum) |
| **Conftest** | open-policy-agent/conftest | Apache-2.0 | US$ 0 | Sim (tarball + checksum; roda SEU Rego de `./policy`) |

> A imagem também inclui pacotes-base do **Alpine Linux** e, para o Checkov, um runtime **Python**
> com a árvore de dependências do Checkov (várias licenças OSI). A lista de materiais autoritativa
> é o **SBOM SPDX** de cada release — **atestado** para a imagem (`actions/attest-sbom`; verifique
> com `gh attestation verify`) e publicado por-binário (`*.sbom.json`). A tabela acima é o resumo
> humano dos scanners de topo.

> Pontos de atenção de licenciamento (não monetários, mas de conformidade):
> - **Bases de dados de vulnerabilidade** (ex.: grype DB) podem ter **termos próprios** distintos
>   do código do scanner. A `:full` congela o grype DB no build (com `GRYPE_DB_VALIDATE_AGE=false`,
>   sem expiração) — confirmar os termos de redistribuição do DB. _Gap conhecido._
> - **Marcas/trademarks**: Apache-2.0 (cláusula 6) não concede direito sobre nomes/marcas dos
>   scanners. Empacotá-los não autoriza uso da marca para promover o Quorum.
> - Os avisos de licença/atribuição já estão consolidados em **`THIRD_PARTY_NOTICES.md`** — antes
>   um _gap_, agora **fechado**.

Custo **monetário** total de licenciamento (Quorum + 12 scanners): **US$ 0**. O custo aqui é de
**conformidade/atribuição**, não financeiro.

---

## 6. Equipe (perfis e faixas)

O custo dominante do projeto é **tempo humano**. As faixas salariais abaixo são **estimativas
de mercado** (USD anual fully-loaded e o equivalente BRL aproximado) e variam enormemente por
geografia e senioridade — tratar como **ordem de grandeza**, não cotação.

| Perfil | Responsabilidade no Quorum | Faixa USD/ano (est.) | Faixa BRL/mês (est.) |
|---|---|---|---|
| **Eng. Go / Plataforma (sênior)** | Core (orchestrator, correlate, consensus, model), 12 adapters | US$ 120k–200k | R$ 18k–40k |
| **Eng. Segurança / AppSec** | Crosswalk (AVD/CIS + hub C-#### do kubescape para K8s), severidade, validação de consenso, threat model | US$ 110k–180k | R$ 16k–35k |
| **Eng. DevOps / Supply chain** | CI/CD, cosign/SLSA, SBOM atestado, GHCR, GoReleaser, hardening de imagem | US$ 110k–180k | R$ 16k–35k |
| **Tech writer / DevRel** (parcial) | Docs (este conjunto, publicado em GitHub Pages), README, exemplos, adoção | US$ 80k–130k | R$ 10k–22k |
| **Maintainer/PM** (parcial) | Triagem de issues/PR, releases, roadmap | US$ 100k–160k | R$ 14k–28k |

> Conversões BRL são aproximadas e assumem _fully-loaded_ ÷ 12 a câmbio R$ 5,50; encargos e
> impostos brasileiros (CLT/PJ) **não** estão modelados em detalhe.

### 6.1 Composição por cenário

| Cenário | Composição típica | FTE total (est.) | Custo anual USD (est.) | Custo mensal BRL (est.) |
|---|---|---:|---:|---:|
| **Mantenedor solo OSS** | 1 pessoa cobrindo todos os papéis, **tempo parcial/voluntário** | 0,1–0,3 FTE | US$ 0 (voluntário) a ~US$ 50k | R$ 0 a ~R$ 23k |
| **Time enxuto** | 1 Go sênior + 1 AppSec/DevOps híbrido + writer parcial | ~2,3 FTE | ~US$ 350k–500k | ~R$ 160k–230k |
| **Time dedicado** | 2 Go + 1 AppSec + 1 DevOps + writer + maintainer parcial | ~4,5–5 FTE | ~US$ 650k–950k | ~R$ 300k–435k |

> No cenário **solo OSS**, o custo financeiro real costuma ser **próximo de zero** (trabalho
> voluntário + cotas gratuitas do GitHub para OSS). O custo verdadeiro é **risco de bus factor**
> e velocidade limitada de manutenção — agravado com **12 scanners** para acompanhar.

---

## 7. Operação e manutenção (recorrente)

Mesmo sem runtime hospedado, há **manutenção contínua** — e é onde mora o custo real do projeto.
Com o dobro de scanners, esta é a linha que mais cresceu desde a v0.2.3.

| Atividade recorrente | Frequência (est.) | Esforço (est.) | Por quê |
|---|---|---|---|
| **Bump de versões de scanner** (`Dockerfile.full` ARGs, 12 pins) | mensal/trimestral | 1–3 dias | Scanners lançam rápido; pins ficam obsoletos; kubescape/tfsec/terrascan/regula/conftest exigem re-resolver checksum |
| **Rebuild da imagem `:full`** (grype DB congelado) | por release / quando DB envelhece | automatizado + revisão | DB congela no build (`GRYPE_DB_VALIDATE_AGE=false`); sem rebuild, fica velho |
| **Acompanhar mudanças de output dos scanners** | a cada major do scanner | 1–5 dias | Parsers/adapters quebram se o JSON muda (12 parsers agora) |
| **Manutenção dos contract tests** (fixtures em `internal/adapter/testdata`) | junto com bumps | horas | Garantir parsing fiel ao modelo canônico; cobertura no CI |
| **Crosswalk** (regra→controle AVD/CIS e hub C-#### do kubescape) | conforme novas regras | horas–dias | Mapear novas regras; consenso IaC (aws/azure/gcp) e K8s |
| **Triagem de issues/PR + release** | contínua | variável | Saúde do projeto OSS |
| **Hardening de supply chain** (pins por digest, base image, SLSA/SBOM) | trimestral | horas | Manter atestações e bases pinadas por `@sha256` |
| **Renovação de dependências Go** (Dependabot/manual) | mensal | horas | Segurança/atualidade |

**Custo de manutenção monetizado (estimativa, sobre o tempo de equipe):**

| Cenário | Esforço de manutenção/mês (est.) | Custo mensal USD (est.) | Custo mensal BRL (est.) |
|---|---:|---:|---:|
| **Solo OSS** | 3–8 dias (voluntário) | US$ 0 (ou custo de oportunidade) | R$ 0 |
| **Time enxuto** | ~0,5–0,7 FTE alocado | ~US$ 8k–14k | ~R$ 44k–77k |
| **Time dedicado** | ~1–1,3 FTE alocado | ~US$ 15k–22k | ~R$ 82k–121k |

> Custo de infra recorrente (Actions + storage) é **marginal** perto do custo de tempo: mesmo
> no pior caso privado estimado (§3), some ~US$ 25–45/mês — uma fração de um único dia de
> engenharia.

---

## 8. Custo de escalabilidade

A escalabilidade do Quorum tem **dois vetores de custo distintos**, e é importante não
confundi-los.

### 8.1 Escalar o **produto** (mais adapters, mais cobertura)

Adicionar um scanner = adicionar um `Adapter` (ver `internal/adapter/`); **nada no core muda**.
O custo é **linear e previsível**, dominado por engenharia, não por infra. A passagem de 6 para
12 scanners é a materialização exata deste vetor.

```mermaid
flowchart LR
    A["Novo scanner desejado"] --> B["Escrever adapter<br/>(Name/Version/Supports/Capabilities/Run + parser)"]
    B --> C["Contract test + fixtures<br/>(internal/adapter/testdata)"]
    C --> D["Crosswalk de regras<br/>(se MISCONFIG/K8S_POSTURE)"]
    D --> E["Empacotar na :full<br/>(ARG de versão, pin/checksum)"]
    E --> F["Custo recorrente:<br/>manter o pin + parser"]
```

| Item de custo ao adicionar 1 adapter | Esforço único (est.) | Custo recorrente |
|---|---|---|
| Implementar adapter + parser | 2–5 dias-eng | — |
| Contract test + fixtures | 0,5–1 dia-eng | manutenção a cada major do scanner |
| Crosswalk (se misconfig/K8s posture) | 0,5–2 dias-eng | atualizar conforme novas regras |
| Empacotar na `:full` (ARG/pin/checksum) | horas | +tamanho da imagem; +tempo de build; +bump recorrente |
| Aumento do tempo de varredura do consumidor | — | scanners rodam em paralelo (goroutines), mas competem por CPU/RAM/IO |

> Cada novo scanner empacotado **aumenta o tamanho da `:full`** (mais storage, mais tempo de
> pull pelo consumidor) e **adiciona uma dívida de manutenção recorrente** (mais um pin, mais um
> parser para acompanhar). Com 12 motores, esse é o custo de longo prazo mais subestimado — e o
> que mais pesou na v0.7.x.

### 8.2 Escalar o **build/CI** (mais commits, mais releases)

| Driver de crescimento | Efeito no custo | Mitigação |
|---|---|---|
| Mais PRs/commits | mais minutos de CI/E2E | `paths-ignore`, cache (já em uso) |
| Mais releases | mais builds `:full` (lentos, ~2–3 GB) + mais tags no GHCR | retenção/GC; release menos frequente |
| Build arm64 via QEMU | minutos caros (emulação) | runner arm nativo (futuro) |
| Mais scanners na `:full` | build mais longo + imagem maior | manter `:slim` como caminho BYO-scanners |

### 8.3 Escalar a **adoção** (mais consumidores)

| Driver | Quem paga | Custo p/ o projeto |
|---|---|---|
| Mais `docker pull` / downloads | Borda do GHCR/GitHub | ~US$ 0 (egress coberto pelo GitHub) |
| Mais execuções de varredura | **Consumidor** (CI dele) | **US$ 0 para o Quorum** |
| Mais issues/suporte | Equipe | tempo (ver §7) |

> Propriedade-chave do modelo CLI: **a adoção escala sem custo de runtime para o projeto**. Mais
> usuários não aumentam a conta de cloud do Quorum (não há cloud); aumentam apenas a carga de
> **suporte/manutenção** (tempo humano). A GitHub Action (`action.yml`, composite) e a tag móvel
> `v0` reduzem o atrito de adoção sem transferir custo de runtime ao projeto.

---

## 9. Resumo executivo de custos

| Categoria | Solo OSS (est.) | Time enxuto (est.) | Time dedicado (est.) |
|---|---|---|---|
| Build/CI (Actions) | US$ 0 (público) | ~US$ 0–21/mês | ~US$ 21–60/mês |
| Storage (GHCR/Releases) | US$ 0 (público) | ~US$ 0–22/mês | ~US$ 8–22/mês |
| Monitoramento runtime | N/A (US$ 0) | N/A | N/A |
| Licenciamento (Quorum + 12 scanners) | US$ 0 | US$ 0 | US$ 0 |
| Equipe + manutenção | US$ 0 (voluntário) | ~US$ 350k–500k/ano | ~US$ 650k–950k/ano |
| **Custo total dominante** | **tempo voluntário** | **folha de pagamento** | **folha de pagamento** |

```mermaid
pie showData
    title Composição de custo (time dedicado, estimativa)
    "Equipe / manutenção" : 96
    "Build/CI" : 1
    "Storage" : 1
    "Licenciamento" : 0
    "Runtime hospedado" : 0
```

> Mensagem central: **>95% do custo é equipe/tempo**. Infra de build/distribuição é marginal
> (mesmo com a `:full` maior por 12 scanners); licenciamento e runtime hospedado são **zero**.
> Otimizar custo = otimizar **eficiência de manutenção** (automatizar bumps dos 12 pins, manter
> contract tests verdes, reduzir dívida de adapters).

### Checklist de governança de custos

- [ ] Definir política de **retenção/GC** de tags no GHCR (controla storage; ainda mais relevante com `:full` de ~2–3 GB).
- [ ] Adicionar `paths-ignore` para PRs docs-only no `e2e.yml`/`ci.yml` (corta minutos).
- [ ] Automatizar **bump das 12 versões de scanner** (ex.: Dependabot/Renovate p/ ARGs do Dockerfile) incl. re-resolver checksums.
- [x] **Documentar as licenças/atribuições** de cada scanner empacotado na `:full` (`THIRD_PARTY_NOTICES.md` + SBOM SPDX atestado).
- [ ] Confirmar **termos de redistribuição do grype DB** congelado na `:full`.
- [ ] Avaliar runner **arm nativo** para evitar QEMU lento no build `:slim`.
- [ ] Acompanhar consumo de minutos do Actions mensalmente (alertar antes de overage, se privado).

---

## Premissas

- **Câmbio**: US$ 1 ≈ **R$ 5,50**. Valores em BRL são conversões aproximadas; não consideram
  encargos/impostos brasileiros (CLT/PJ) em detalhe.
- **Repositório público OSS**: assume-se que o `quorum-sec-scan` é público, logo GitHub Actions
  e armazenamento de pacotes/artefatos caem em **cotas gratuitas** — daí os cenários "US$ 0".
  As faixas pagas modelam o caso **privado/excedente** apenas como referência.
- **Preço de minuto do Actions (Linux)**: ~US$ 0,008/min (overage típico). O Quorum usa
  **apenas `ubuntu-latest`** (mais barato); macOS/Windows/runners grandes não são usados.
- **Volume de eventos de CI** (PRs, E2E, releases, docs por mês) e **durações de workflow** são
  **estimativas de ordem de grandeza**, não medições — derivadas dos workflows reais
  (`ci.yml`, `e2e.yml`, `release.yml`, `docs.yml`, `tag-major.yml`).
- **Tamanhos de imagem/artefato** não estão medidos no repositório; são qualitativos, inferidos
  do conteúdo dos Dockerfiles (`:full` empacota **os 12 scanners** + Python/Checkov + grype DB;
  `:slim`, só o binário). Ver [10-infraestrutura.md](10-infraestrutura.md) §3.
- **Faixas salariais** são estimativas de mercado fully-loaded e variam fortemente por
  geografia/senioridade; tratar como ordem de grandeza.
- **Licenças dos scanners**: **confirmadas como Apache-2.0** nas versões pinadas em
  `Dockerfile.full`, conforme [`THIRD_PARTY_NOTICES.md`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/THIRD_PARTY_NOTICES.md).
  A lista autoritativa e completa (incl. dependências transitivas e runtime Python do Checkov) é
  o **SBOM SPDX atestado** de cada release. A licença **do Quorum** é confirmada como
  **Apache-2.0** via [`LICENSE`](https://github.com/Martinez1991/quorum-sec-scan/blob/main/LICENSE).
- **Sem runtime hospedado**: o produto roda no CI/estação do consumidor; custos de operação de
  varredura são do **consumidor**, fora do escopo do orçamento do projeto.
