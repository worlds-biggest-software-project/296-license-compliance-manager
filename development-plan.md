# License Compliance Manager — Phased Development Plan

> Project: 296-license-compliance-manager · Created: 2026-05-30
> Purpose: Provide sufficient detail for Claude Code (Opus) to implement each phase end-to-end.

This plan synthesises `research.md`, `features.md`, `standards.md`, `README.md`, and the four `data-model-suggestion-*.md` files. The data layer adopts **Suggestion 3 (Hybrid Relational + JSONB)** as the system of record — explicitly identified in that document as "the most realistic MVP schema" — with **Suggestion 4 (graph)** incorporated as an optional read-side projection in a later phase for transitive conflict analysis, and **Suggestion 2's** audit-log concept folded in as a tamper-evident `audit_log` table.

---

## Technology Decisions

| Concern | Choice | Rationale |
|---------|--------|-----------|
| Language | Python 3.12 | The licence/SBOM ecosystem is Python-first: `cyclonedx-python-lib`, `spdx-tools`, `license-expression`, `packageurl-python`, `scancode-toolkit`. AI-native features (NL policy translation, AI-code provenance) need first-class LLM SDK support, which Python provides. The domain is data-and-parsing heavy, not latency-critical, so a runtime like Go/Rust buys little. |
| API framework | FastAPI 0.115+ | Generates an OpenAPI 3.1 spec automatically (a standards requirement — incumbents FOSSA/Snyk/Sonatype all expose OpenAPI 3). Pydantic v2 models double as request/response validation and as the JSONB-shape validators that Suggestion 3 mandates at the application boundary. Native async for fan-out to deps.dev/ClearlyDefined. |
| Database | PostgreSQL 16 | Suggestion 3 hybrid schema: normalised core tables + JSONB for ecosystem metadata, scan findings, SBOM documents, AI signals. GIN indexes for JSONB queryability; recursive CTEs for MVP dependency traversal; `tsvector` for licence-text search. ACID is non-negotiable for a compliance audit trail. |
| ORM & migrations | SQLAlchemy 2.0 + Alembic | Mature JSONB support with typed query builder; Alembic handles both DDL and JSONB-shape documentation. |
| JSONB validation | Pydantic v2 | Enforce the documented shape of every JSONB column at the application boundary (Suggestion 3's explicit requirement). One Pydantic model per JSONB column, reused by the API layer. |
| Task queue | Celery 5 + Redis 7 | Scans are long-running (clone repo → parse manifests → enrich licences → evaluate policy → generate SBOM). Webhook-triggered CI scans must return 202 immediately and process asynchronously. Redis doubles as Celery broker, result backend, and policy-evaluation cache. |
| LLM provider | Anthropic SDK (`anthropic`) | Powers the four AI-native differentiators: NL→policy translation, AI-code provenance detection, conflict-resolution recommendations, attribution-notice generation. Pluggable behind an `LLMClient` protocol so the provider can be swapped. |
| Dependency parsing | `packageurl-python` + per-ecosystem manifest parsers | Canonical Package URL (purl) identity across ecosystems; manifest parsers for npm/PyPI/Maven/Cargo/Go/NuGet lockfiles. |
| Licence enrichment | deps.dev + ClearlyDefined + OSI API clients | deps.dev (free, no-auth, 50M+ package versions) is the primary licence ground-truth source; ClearlyDefined is the fallback; OSI API determines OSI-approval at query time (standards.md). |
| Licence text matching | `scancode-toolkit` (Dice-coefficient/template match) | High-accuracy detection of declared/observed licences in source files where no package metadata exists, plus REUSE-style file-level SPDX tags. |
| SBOM generation | `cyclonedx-python-lib` + `spdx-tools` | First-class CycloneDX 1.6 (ECMA-424) and SPDX 2.3/3.0 output — both required (standards.md "must support both"). Validate against NTIA Minimum Elements. |
| SPDX expression engine | `license-expression` | Parse/normalise/compare SPDX expressions like `(MIT OR Apache-2.0) AND BSD-3-Clause` for policy matching and conflict detection. |
| Graph projection (later) | Apache AGE on the same PostgreSQL | Suggestion 4's transitive conflict/propagation queries without operating a second database; added as a read-side projection in Phase 9. |
| Frontend | React 18 + Vite + TypeScript, TanStack Query, shadcn/ui | Dashboard for legal/DevSecOps consumers (compliance status, violation triage, SBOM download, NL-policy authoring). API-first: the SPA consumes the same OpenAPI surface as CI/CD. |
| Auth | API keys (CI/CD) + OAuth 2.0 / OIDC (SSO) | Matches every incumbent (standards.md OAuth 2.0 section). API keys for build-time gates; OIDC for human users. |
| CLI | `typer` | `lcm scan`, `lcm sbom`, `lcm policy check` — the build-time enforcement entry point used inside CI jobs; produces SARIF-style and exit-code output for gating. |
| Containerisation | Docker + docker-compose | Self-hosted deployment is a primary mode (README, parity with FOSSology/SCANOSS). Compose stack: api, worker, postgres, redis, web. |
| Testing | pytest + pytest-asyncio + testcontainers + Vitest | Unit + mocked-integration + real-integration (Postgres/Redis via testcontainers) + fixture-based SBOM round-trip tests; Vitest for the SPA. |
| Quality tools | ruff (lint+format), mypy (strict), pre-commit | Standard, fast Python toolchain; the project must itself be REUSE-compliant (it is a compliance tool). |
| Package manager | uv | Fast, lockfile-based, reproducible builds. |

### Project Structure

```
license-compliance-manager/
├── pyproject.toml
├── uv.lock
├── Dockerfile
├── docker-compose.yml
├── alembic.ini
├── .pre-commit-config.yaml
├── REUSE.toml                      # the tool is itself REUSE-compliant
├── src/
│   └── lcm/
│       ├── __init__.py
│       ├── main.py                 # FastAPI app factory
│       ├── config.py               # Pydantic Settings (env-driven)
│       ├── db/
│       │   ├── base.py             # SQLAlchemy engine/session
│       │   ├── models/             # ORM models (one module per aggregate)
│       │   └── migrations/         # Alembic versions
│       ├── schemas/                # Pydantic API + JSONB-shape models
│       ├── domain/
│       │   ├── purl.py             # Package URL helpers
│       │   ├── licenses/           # SPDX list, families, expression eval
│       │   ├── policy/             # policy condition model + evaluator
│       │   └── compliance.py       # compliance status computation
│       ├── ingestion/
│       │   ├── manifests/          # per-ecosystem lockfile parsers
│       │   ├── enrich/             # deps.dev, ClearlyDefined, OSI clients
│       │   └── scancode_adapter.py # file-level licence text detection
│       ├── sbom/
│       │   ├── cyclonedx.py
│       │   ├── spdx.py
│       │   └── ntia.py             # NTIA minimum-elements validator
│       ├── ai/
│       │   ├── client.py           # LLMClient protocol + Anthropic impl
│       │   ├── nl_policy.py        # NL → policy conditions
│       │   ├── provenance.py       # AI-generated-code licence provenance
│       │   ├── remediation.py      # conflict-resolution suggestions
│       │   └── attribution.py      # attribution-notice generation
│       ├── scanning/
│       │   ├── tasks.py            # Celery scan pipeline
│       │   └── pipeline.py         # orchestrator: clone→parse→enrich→eval→sbom
│       ├── api/
│       │   ├── deps.py             # auth, db-session dependencies
│       │   ├── v1/                 # routers: projects, scans, policies, sbom, violations, ai
│       │   └── webhooks/           # CI/CD + VCS webhook receivers
│       ├── graph/                  # Phase 9: Apache AGE projection
│       └── auth/                   # API keys, OAuth2/OIDC
├── cli/
│   └── lcm_cli/                    # typer CLI (lcm scan / sbom / policy check)
├── web/                            # React + Vite SPA
│   ├── package.json
│   └── src/
└── tests/
    ├── unit/
    ├── integration/
    ├── e2e/
    └── fixtures/                   # sample lockfiles, SBOMs, licence texts
```

The structure groups by concern (ingestion, domain, sbom, ai, api), not by phase, so every phase is purely additive.

---

## Phase 1: Foundation & Domain Primitives

### Purpose
Establish the project skeleton, configuration, database connectivity, the core relational+JSONB schema, and the two domain primitives every later phase depends on: the Package URL (purl) and the SPDX licence model. After this phase the service boots, connects to Postgres, runs migrations, and can classify any SPDX identifier into a licence family — but does no scanning yet.

### Tasks

#### 1.1 — Project scaffold, config, and tooling

**What**: A bootable FastAPI app with environment-driven settings, Docker/compose, and the CI quality gate.

**Design**:
- `lcm/config.py` — Pydantic `Settings`:
```python
class Settings(BaseSettings):
    database_url: str = "postgresql+psycopg://lcm:lcm@localhost:5432/lcm"
    redis_url: str = "redis://localhost:6379/0"
    anthropic_api_key: SecretStr | None = None
    llm_model: str = "claude-opus-4-8"
    deps_dev_base_url: str = "https://api.deps.dev/v3"
    clearlydefined_base_url: str = "https://api.clearlydefined.io"
    osi_licenses_url: str = "https://api.opensource.org/licenses/"
    scan_workspace_dir: Path = Path("/tmp/lcm-scans")
    model_config = SettingsConfigDict(env_prefix="LCM_", env_file=".env")
```
- `lcm/main.py` — `create_app() -> FastAPI` factory; mounts `/health` (returns `{"status":"ok","db":bool,"redis":bool}`), `/v1` routers (empty for now), and the auto OpenAPI at `/openapi.json`.
- `docker-compose.yml` services: `postgres:16`, `redis:7`, `api`, `worker`, `web`.
- `pyproject.toml` configures ruff, mypy (strict), pytest; `.pre-commit-config.yaml` runs ruff + mypy.

**Testing**:
- `Unit: Settings loads from env with LCM_ prefix → fields populated`
- `Unit: missing DATABASE_URL falls back to default`
- `Integration (real, testcontainers): GET /health with live Postgres+Redis → 200, db=true, redis=true`
- `Integration (mocked): GET /health with Redis down → 200, redis=false, db=true`
- `E2E: docker compose up → GET /health returns 200`

#### 1.2 — Core schema & migrations (Suggestion 3 hybrid)

**What**: SQLAlchemy 2.0 models + initial Alembic migration for organisation/project hierarchy, component registry, licence, dependency graph, policy, scan, sbom, and audit-log tables.

**Design**: Implement the DDL from `data-model-suggestion-3.md` verbatim as the system of record. Tables: `organization`, `project`, `project_version`, `component`, `component_version`, `license`, `component_license`, `project_dependency`, `policy`, `policy_evaluation`, `policy_violation`, `scan_job`, `scan_finding`, `sbom`, `audit_log`. Key conventions:
- UUID PKs (`gen_random_uuid()`), `TIMESTAMPTZ` timestamps.
- JSONB columns: `component.ecosystem_metadata`, `component_version.checksums/extra_metadata`, `license.obligations`, `component_license.detection_detail`, `project_dependency.resolved_licenses`, `policy.conditions`, `policy_evaluation.evaluation_detail`, `policy_violation.violation_detail/suppression_detail`, `scan_job.config/summary/error_detail`, `scan_finding.finding_data`, `sbom.document/summary`, `audit_log.before_state/after_state/context`.
- GIN indexes: `component.ecosystem_metadata`, `scan_finding.finding_data`; B-tree on `scan_finding.finding_type`, `audit_log (entity_type, entity_id, occurred_at)`.
- One Pydantic model per JSONB column in `lcm/schemas/jsonb.py` (e.g. `LicenseObligations`, `PolicyCondition`, `DetectionDetail`, `ViolationDetail`) used to validate before insert and parse after read.

**Testing**:
- `Integration (real): alembic upgrade head → all 15 tables exist with expected columns`
- `Integration (real): alembic upgrade head then downgrade base → clean teardown`
- `Unit: LicenseObligations Pydantic model rejects unknown copyleft_scope value → ValidationError`
- `Unit: PolicyCondition with operator not in {is,is_not,matches,contains} → ValidationError naming the field`
- `Integration (real): insert component with invalid ecosystem_metadata shape via service layer → rejected before DB write`

#### 1.3 — Package URL (purl) domain helper

**What**: Parsing, normalisation, and comparison of Package URLs across ecosystems.

**Design**: `lcm/domain/purl.py` wrapping `packageurl-python`:
```python
@dataclass(frozen=True)
class Purl:
    type: str        # npm, pypi, maven, cargo, golang, nuget
    namespace: str | None
    name: str
    version: str | None
    @classmethod
    def parse(cls, s: str) -> "Purl": ...
    def to_string(self) -> str: ...            # canonical, lowercased type
    def coordinate(self) -> str: ...           # type+namespace+name without version
```
Normalise per ecosystem rules (npm scopes → namespace, Maven groupId → namespace, case rules).

**Testing**:
- `Unit: parse "pkg:npm/@angular/core@17.0.0" → type=npm namespace=@angular name=core version=17.0.0`
- `Unit: parse "pkg:maven/org.apache.commons/commons-lang3@3.14.0" → namespace=org.apache.commons`
- `Unit: round-trip parse→to_string is idempotent for 6 ecosystem fixtures`
- `Unit: parse invalid string → ValueError`

#### 1.4 — SPDX licence model & family classification

**What**: A bootstrapped local SPDX licence list with family classification (permissive / weak-copyleft / strong-copyleft / proprietary / unknown) and an SPDX-expression evaluator.

**Design**:
- `lcm/domain/licenses/families.py`: `classify(spdx_id: str) -> LicenseFamily`. Seed table mapping copyleft families (GPL-*, AGPL-* → strong-copyleft; LGPL-*, MPL-*, EPL-* → weak-copyleft; MIT/BSD/Apache/ISC → permissive). Defaults to `unknown`.
- `lcm/domain/licenses/spdx_list.py`: loads the SPDX licence list (vendored JSON, refreshed via a script) into the `license` table on first migration, populating `obligations` JSONB from a curated map.
- `lcm/domain/licenses/expression.py` wrapping `license-expression`:
```python
def parse_expr(expr: str) -> LicenseExpr
def licenses_in(expr: str) -> set[str]          # {"MIT","Apache-2.0"}
def highest_risk_family(expr: str) -> LicenseFamily
```

**Testing**:
- `Unit: classify("GPL-3.0-only") → strong-copyleft`
- `Unit: classify("Apache-2.0") → permissive; classify("LGPL-3.0-only") → weak-copyleft`
- `Unit: classify("NOASSERTION") → unknown`
- `Unit: licenses_in("(MIT OR Apache-2.0) AND BSD-3-Clause") → {MIT, Apache-2.0, BSD-3-Clause}`
- `Unit: highest_risk_family("MIT OR GPL-3.0-only") → strong-copyleft`
- `Fixture: seed loader populates >= 600 licences with correct osi_approved flags`

---

## Phase 2: Dependency Ingestion & the Component Registry

### Purpose
Build the engine that turns a code repository into a resolved dependency graph of components and versions, stored in the shared registry. This is the input substrate for every downstream capability. After this phase the system can take a manifest/lockfile and produce a complete `project_dependency` graph with purls — without yet knowing licences.

### Tasks

#### 2.1 — Manifest & lockfile parsers (multi-ecosystem)

**What**: Pluggable parsers that extract direct and transitive dependencies (with scope and depth) from ecosystem lockfiles.

**Design**: `lcm/ingestion/manifests/` with a registry:
```python
class ManifestParser(Protocol):
    ecosystem: str
    lockfiles: tuple[str, ...]            # e.g. ("package-lock.json","npm-shrinkwrap.json")
    def parse(self, repo_root: Path) -> list[ResolvedDependency]: ...

@dataclass
class ResolvedDependency:
    purl: Purl
    scope: str            # runtime|dev|test|optional|peer
    is_direct: bool
    depth: int
    parent_purl: Purl | None
```
MVP parsers: npm (`package-lock.json` v2/v3), PyPI (`poetry.lock`, `requirements.txt`+resolution, `uv.lock`), Maven (`pom.xml` resolved tree via `dependency:tree` text), Cargo (`Cargo.lock`), Go (`go.sum`/`go.mod`), NuGet (`packages.lock.json`). `detect(repo_root) -> list[ManifestParser]` chooses parsers by lockfile presence.

**Testing**:
- `Fixture: package-lock.json v3 → N deps with correct direct/transitive split and depths`
- `Fixture: Cargo.lock → all releases with version pins`
- `Fixture: monorepo with both package-lock.json and Cargo.lock → both parsers selected`
- `Unit: malformed lockfile → ParserError naming the file, not a crash`
- `Fixture: dev-only dependency tagged scope=dev`

#### 2.2 — Repository acquisition

**What**: Clone or accept-upload of a repository into an isolated workspace for scanning.

**Design**: `lcm/ingestion/source.py`:
```python
def acquire(source: ScanSource, workspace: Path) -> Path  # returns repo root
# ScanSource: {kind: "git"|"archive"|"path", url|upload_ref|local_path, ref?}
```
Git clones are shallow (`--depth 1 --branch <ref>`). Archives (zip/tar) are extracted with path-traversal protection. Enforce a max-size limit (config). Workspaces are cleaned in a `finally`.

**Testing**:
- `Integration (mocked git): git source → shallow clone invoked with ref`
- `Unit: zip with ../ path entry → rejected (zip-slip protection)`
- `Unit: archive exceeding max size → SourceTooLargeError`
- `Integration (real): clone a small public repo fixture → repo root contains expected files` (marked optional/network)

#### 2.3 — Component registry upsert

**What**: Persist resolved dependencies into the shared `component` / `component_version` registry and the `project_dependency` graph for a `project_version`.

**Design**: `lcm/ingestion/registry.py`:
```python
def upsert_components(session, deps: list[ResolvedDependency]) -> dict[str, UUID]
    # idempotent MERGE on component.package_url (coordinate) and component_version.package_url
def record_dependency_graph(session, project_version_id, deps, purl_to_cvid) -> None
    # populates project_dependency with is_direct, scope, depth, parent linkage
```
Registry is tenant-shared (Suggestion 1/3 dedup guidance); only `project_dependency` is project-scoped. Re-scans must not duplicate components.

**Testing**:
- `Integration (real): upsert same dep twice → single component row (idempotent)`
- `Integration (real): two projects sharing express@4.18.2 → one component_version, two project_dependency rows`
- `Integration (real): dependency graph preserves depth and parent linkage`
- `Unit: resolved_licenses JSONB left empty at this stage`

---

## Phase 3: Licence Detection & Enrichment

### Purpose
The heart of the product — determine the licence of every component with high accuracy. Combines declared metadata from public sources (deps.dev, ClearlyDefined) with file-level text detection (scancode) and OSI-approval lookup, recording detection source and confidence. After this phase a scanned project has a fully populated licence inventory.

### Tasks

#### 3.1 — Public-source enrichment clients

**What**: Async clients for deps.dev (primary), ClearlyDefined (fallback), and the OSI API (approval status), with caching.

**Design**: `lcm/ingestion/enrich/`:
```python
class LicenseSource(Protocol):
    async def lookup(self, purl: Purl) -> LicenseEvidence | None

@dataclass
class LicenseEvidence:
    spdx_expression: str | None       # e.g. "MIT", "Apache-2.0 OR MIT"
    source: str                        # "deps.dev"|"clearlydefined"
    confidence: float                  # source-derived
    raw: dict                          # stored in detection_detail JSONB
```
`EnrichmentService.enrich(purl)` tries deps.dev, falls back to ClearlyDefined, then OSI API to set `osi_approved`. Responses cached in Redis (TTL 7 days) keyed by purl coordinate. httpx with retry/backoff; degrade gracefully on outage (return None, mark `unknown`).

**Testing**:
- `Integration (mocked): deps.dev returns MIT → LicenseEvidence(source=deps.dev, spdx=MIT)`
- `Integration (mocked): deps.dev 404 then ClearlyDefined hit → fallback used`
- `Integration (mocked): both sources fail → returns None, no exception`
- `Unit: second lookup within TTL served from Redis, zero HTTP calls`
- `Integration (mocked): OSI API marks GPL-3.0-only osi_approved=true`

#### 3.2 — File-level licence text detection (scancode adapter)

**What**: Detect declared/observed licences in source files (LICENSE files, file headers, REUSE SPDX tags) where package metadata is missing or low-confidence.

**Design**: `lcm/ingestion/scancode_adapter.py`:
```python
def scan_paths(paths: list[Path]) -> list[FileLicenseHit]
@dataclass
class FileLicenseHit:
    file_path: str
    spdx_id: str
    confidence: float        # 0..1 from match score
    line_start: int
    line_end: int
    method: str              # "template_match"|"reuse_tag"|"header"
```
Wraps scancode-toolkit; also implements a fast REUSE.toml / `SPDX-License-Identifier:` header reader for the common case. Results map into `component_license` with `detection_source="observed"` and into `detection_detail` JSONB.

**Testing**:
- `Fixture: file with "SPDX-License-Identifier: Apache-2.0" header → hit Apache-2.0 confidence>=0.99 method=reuse_tag`
- `Fixture: full MIT LICENSE file → MIT template_match confidence>=0.95`
- `Fixture: file with no licence → no hit`
- `Fixture: REUSE.toml mapping → per-file licences resolved`

#### 3.3 — Detection reconciliation & inventory

**What**: Merge declared (public-source) and observed (file-level) evidence into a single concluded licence per component version, recording all sources and a confidence-ranked conclusion.

**Design**: `lcm/domain/licenses/reconcile.py`:
```python
def conclude(evidence: list[ComponentLicenseRecord]) -> Conclusion
# Precedence: concluded (human/AI override) > declared(high-conf) > observed > unknown.
# Conflicting declared vs observed → flagged with needs_review=True in detection_detail.
```
Writes one `component_license` row per `(component_version, license, detection_source)`; sets `project_dependency.resolved_licenses` (denormalised) for fast inventory queries. Detection sources enum: `declared | observed | concluded | ai_inferred`.

**Testing**:
- `Unit: declared MIT (0.99) + observed MIT (0.95) → concluded MIT, no review flag`
- `Unit: declared MIT + observed GPL-3.0-only → concluded by precedence but needs_review=True`
- `Unit: no evidence → concluded NOASSERTION/unknown`
- `Integration (real): inventory query returns one resolved licence per dependency`

---

## Phase 4: Policy Engine & Compliance Evaluation

### Purpose
Convert the licence inventory into pass/warn/block decisions against organisation policies. This is the enforcement core that CI/CD gates depend on. After this phase, a scanned project version produces a deterministic compliance status with itemised violations.

### Tasks

#### 4.1 — Policy condition model & evaluator

**What**: A deterministic evaluator that matches policy conditions against a project version's resolved licences.

**Design**: `lcm/domain/policy/`:
```python
class Condition(BaseModel):
    subject: Literal["license_family","spdx_id","spdx_expression","ecosystem","component_name"]
    operator: Literal["is","is_not","matches","contains"]
    value: str
    scope: str | None = None                 # runtime|dev|...
    applies_to_tags: list[str] | None = None  # project tags, e.g. ["customer-facing"]

class Policy(BaseModel):
    id: UUID; name: str; severity: Literal["block","warn","info"]
    conditions: list[Condition]; is_active: bool

def evaluate(policy: Policy, inventory: Inventory, project_tags: list[str]) -> list[Violation]
```
A condition matches a dependency when subject/operator/value match AND (no scope or scope matches) AND (no applies_to_tags or tag intersects). `spdx_expression contains "AGPL"` matches any licence in the expression. Project-version result = worst severity among matched active policies (`block` > `warn` > `info` > `pass`).

**Testing**:
- `Unit: condition {license_family is strong-copyleft} matches GPL-3.0-only dep → violation`
- `Unit: condition scope=runtime does NOT match a dev-scope GPL dep`
- `Unit: applies_to_tags=[customer-facing] skipped when project lacks tag`
- `Unit: project with block + warn violations → status=fail (block)`
- `Unit: no matches → pass, zero violations`

#### 4.2 — Compliance evaluation persistence & suppression

**What**: Persist `policy_evaluation` + `policy_violation` rows, support suppression with justification and expiry, and compute the rollup compliance status.

**Design**: `lcm/domain/compliance.py`:
```python
def run_evaluation(session, project_version_id) -> EvaluationResult
# loads active org policies, evaluates, writes policy_evaluation + policy_violation,
# carries forward existing non-expired suppressions, recomputes status.
def suppress(session, violation_id, by, reason, expires_at) -> None
```
`policy_violation.suppression_detail` JSONB: `{by, reason, expires_at}`. Status: `compliant | warning | non_compliant`. Every evaluation and suppression writes an `audit_log` row (before/after state) — the tamper-evident trail from Suggestion 2.

**Testing**:
- `Integration (real): evaluation persists violations and a policy_evaluation row`
- `Integration (real): suppress a block violation → status drops from non_compliant to compliant`
- `Integration (real): expired suppression no longer suppresses on re-eval`
- `Integration (real): every suppression writes one audit_log row with actor + reason`

---

## Phase 5: SBOM Generation & Standards Output

### Purpose
Produce regulator-ready SBOMs in both dominant formats and validate them against the NTIA baseline. This is the primary deliverable for legal/procurement buyers and the federal/EU regulatory drivers. After this phase, any scanned project version can export a valid CycloneDX and SPDX SBOM.

### Tasks

#### 5.1 — CycloneDX 1.6 generation

**What**: Generate a CycloneDX 1.6 (ECMA-424) JSON SBOM from a project version's component/licence/dependency data.

**Design**: `lcm/sbom/cyclonedx.py` using `cyclonedx-python-lib`:
```python
def build_cyclonedx(session, project_version_id) -> dict   # serialisable JSON
```
Each component → BOM component with `purl`, `name`, `version`, `licenses` (SPDX id or expression), `hashes` from `checksums`. Emit `dependencies` graph from `project_dependency`. Include `serialNumber` (urn:uuid), `metadata.tools` (lcm + version), `metadata.timestamp`. Store full doc in `sbom.document` JSONB with `format="cyclonedx-1.6"`.

**Testing**:
- `Integration (real): generate from a 3-component fixture project → valid CycloneDX 1.6 JSON (schema-validates)`
- `Unit: SPDX expression licence emitted as expression, single licence as id`
- `Unit: dependency graph edges present and acyclic-rendered`
- `Fixture: round-trip — generated SBOM re-parses to same component set`

#### 5.2 — SPDX 2.3 / 3.0 generation

**What**: Generate SPDX 2.3 (tag-value + JSON) and SPDX 3.0 JSON SBOMs.

**Design**: `lcm/sbom/spdx.py` using `spdx-tools`: packages with `SPDXID`, `licenseDeclared`/`licenseConcluded`, `downloadLocation`, relationships (`DEPENDS_ON`), `creationInfo`. Store with `format="spdx-2.3"` / `"spdx-3.0"`.

**Testing**:
- `Integration (real): SPDX 2.3 JSON validates against spdx-tools validator`
- `Unit: licenseConcluded uses reconciled conclusion; licenseDeclared uses declared evidence`
- `Fixture: SPDX 3.0 output contains required creationInfo profile`

#### 5.3 — NTIA minimum-elements validator

**What**: Validate any generated SBOM against the NTIA Minimum Elements and report missing fields.

**Design**: `lcm/sbom/ntia.py`:
```python
def validate_ntia(sbom_doc: dict, fmt: str) -> NtiaReport
# checks: supplier, component name, version, unique identifier (purl/SPDXID),
# dependency relationship, author, timestamp.
@dataclass
class NtiaReport: compliant: bool; missing_fields: list[str]
```
Result stored in `sbom.summary` (`{ntia_compliant, missing_fields}`).

**Testing**:
- `Unit: complete CycloneDX → compliant=true, missing=[]`
- `Unit: component lacking version → compliant=false, missing includes "component.version"`
- `Unit: SBOM lacking author/timestamp → flagged`

---

## Phase 6: API Surface, Auth & Async Scan Orchestration

### Purpose
Expose the engine as a versioned REST API with authentication, and wire the scan pipeline behind Celery so CI/CD can trigger asynchronous scans. After this phase the product is usable headlessly end-to-end: authenticate, create a project, trigger a scan, poll status, fetch the SBOM and violations.

### Tasks

#### 6.1 — Authentication (API keys + OAuth2/OIDC)

**What**: API-key auth for machine clients and OAuth2/OIDC for human users, scoped to an organisation.

**Design**: `lcm/auth/`. API keys stored hashed (`argon2`), prefix-indexed for lookup; `api_key` table `{id, org_id, name, hashed_key, scopes, created_at, last_used_at}`. FastAPI dependency `require_auth(scopes)` resolves either a bearer API key or an OIDC JWT (validated against the org IdP's JWKS). Scopes: `scan:write`, `policy:write`, `sbom:read`, `admin`.

**Testing**:
- `Integration (mocked): valid API key with scan:write → request authorised`
- `Integration (mocked): missing/invalid key → 401`
- `Integration (mocked): valid key lacking scope → 403`
- `Integration (mocked): valid OIDC JWT → resolves org + user`
- `Unit: stored key is argon2-hashed, never plaintext`

#### 6.2 — Async scan pipeline (Celery)

**What**: A Celery task chaining acquire → parse → enrich → detect → reconcile → evaluate → SBOM, with `scan_job` status transitions.

**Design**: `lcm/scanning/pipeline.py` + `tasks.py`. State machine: `pending → running → completed | failed`. The task updates `scan_job.summary` (`components_found`, `licenses_detected`, `violations`, `duration_ms`) and writes `scan_finding` rows. `scan_job.config` selects scanners (`["license","ai_provenance"]`). Failures populate `error_detail` and set `failed`. Idempotent: re-running a job for the same project_version reuses the registry.

**Testing**:
- `Integration (real, testcontainers): enqueue scan of fixture repo → job reaches completed, summary populated`
- `Integration (mocked enrich): scan produces licence inventory + evaluation`
- `Integration: enrichment exception → job=failed with error_detail, no partial-commit corruption`
- `Integration: status transitions pending→running→completed observed in order`

#### 6.3 — REST routers (projects, scans, policies, violations, sbom)

**What**: The `/v1` REST surface, fully reflected in the OpenAPI 3.1 spec.

**Design**: `lcm/api/v1/` routers:
```
POST /v1/projects                         create project (name, repo_url, tags)
POST /v1/projects/{id}/scans              trigger scan → 202 {scan_job_id}
GET  /v1/scans/{id}                       scan status + summary
GET  /v1/project-versions/{id}/inventory  resolved licence inventory
GET  /v1/project-versions/{id}/violations active violations
POST /v1/violations/{id}/suppress         {reason, expires_at}
GET  /v1/project-versions/{id}/sbom?format=cyclonedx-1.6|spdx-2.3|spdx-3.0
POST /v1/policies                         create policy (conditions[])
GET  /v1/policies                         list org policies
```
All responses are Pydantic models; errors use RFC 9457 problem+json.

**Testing**:
- `Integration (real): POST /scans → 202 with job id, job enqueued`
- `Integration (real): GET /sbom?format=cyclonedx-1.6 → 200 application/json valid SBOM`
- `Integration (real): POST /violations/{id}/suppress → status recomputed`
- `Integration: unknown project id → 404 problem+json`
- `E2E: create project → scan fixture → poll completed → fetch inventory + SBOM (exit-clean)`

---

## Phase 7: CI/CD Integration & Enforcement Gates

### Purpose
Deliver the build-time enforcement that DevSecOps buyers require — a CLI and webhook receivers that fail builds on policy violations. This converts the platform from a dashboard into a gate. After this phase, a PR introducing a GPL dependency can break the build.

### Tasks

#### 7.1 — CLI (`lcm`)

**What**: A typer CLI for local and CI use: scan a directory, generate an SBOM, and run a policy gate with exit codes.

**Design**: `cli/lcm_cli/`:
```
lcm scan [PATH] --project <slug> [--api <url> --token <key>]
lcm sbom [PATH] --format cyclonedx-1.6 -o sbom.json
lcm policy check [PATH] --fail-on block   # exit 0 pass, 1 violation, 2 error
```
Two modes: local (runs the pipeline in-process against an embedded SQLite for offline checks) and remote (calls the API). `policy check` prints a SARIF 2.1.0 results file (`--sarif out.sarif`) so findings surface in GitHub code-scanning.

**Testing**:
- `E2E: lcm policy check on clean fixture --fail-on block → exit 0`
- `E2E: lcm policy check on fixture with GPL runtime dep → exit 1, violation printed`
- `E2E: lcm sbom -o out.json → valid CycloneDX written`
- `Unit: --sarif output validates against SARIF 2.1.0 schema`
- `E2E: lcm scan --api <mock> --token … → posts to /scans`

#### 7.2 — CI/CD & VCS webhooks

**What**: Webhook receivers (GitHub/GitLab) that trigger scans on push/PR and post a check-run status.

**Design**: `lcm/api/webhooks/`. `POST /v1/webhooks/github` verifies the HMAC signature, enqueues a scan for the pushed ref, and on completion posts a commit status / check-run (pass/fail with violation summary and a deep link). Generic `POST /v1/webhooks/ci` accepts a signed payload for any CI system.

**Testing**:
- `Integration (mocked): GitHub push with valid HMAC → 202, scan enqueued`
- `Integration (mocked): invalid signature → 401, no enqueue`
- `Integration (mocked): scan failed → check-run reported as failure`
- `Integration (mocked): PR event for forked repo without secret access → handled gracefully`

---

## Phase 8: AI-Native Compliance

### Purpose
Deliver the four differentiators that no incumbent offers: natural-language policy authoring, AI-generated-code licence provenance, conflict-resolution recommendations, and automated attribution-notice generation. These are the project's core market wedge. Built on a provider-agnostic LLM client so the engine remains deterministic where it must (Phase 4) and probabilistic only where it adds value.

### Tasks

#### 8.1 — LLM client abstraction

**What**: A typed, mockable LLM client with structured-output (tool-use) support.

**Design**: `lcm/ai/client.py`:
```python
class LLMClient(Protocol):
    async def structured(self, system: str, user: str, schema: type[BaseModel]) -> BaseModel: ...
class AnthropicClient(LLMClient): ...   # uses tool-use for schema-constrained output
```
Centralised prompt templates; all AI outputs validated against Pydantic schemas; every call logged to `audit_log` with model + input hash.

**Testing**:
- `Unit (mocked): structured() returns schema-valid object`
- `Unit (mocked): model returns malformed JSON → retried then ValidationError surfaced`
- `Unit: prompt template renders project context deterministically`

#### 8.2 — Natural-language policy translation

**What**: Translate plain-English policy statements into validated `Condition[]` for human approval before activation.

**Design**: `lcm/ai/nl_policy.py`:
```python
async def translate(nl_text: str) -> list[Condition]
# system prompt: "You convert licence policy statements into structured conditions.
# subjects=[license_family,spdx_id,spdx_expression,ecosystem,component_name],
# operators=[is,is_not,matches,contains]. Output ONLY conditions matching the schema."
```
Stores `nl_source` on the `policy`; conditions require explicit human activation (`is_active=false` until approved). Example: "No GPL in customer-facing products; LGPL permitted internally" → two scoped/tagged conditions.

**Testing**:
- `Unit (mocked): "No AGPL anywhere" → [{spdx_expression contains AGPL, severity block}]`
- `Unit (mocked): tag-scoped phrase → condition with applies_to_tags=[customer-facing]`
- `Unit: generated conditions validate against the Condition schema`
- `Integration (real, opt-in network): live translation produces evaluatable policy`

#### 8.3 — AI-generated-code provenance detection

**What**: Flag source regions likely derived from copyleft-licensed training data, recording suspected source, similarity, and licence obligation.

**Design**: `lcm/ai/provenance.py`. For files in scope, the LLM + embedding-similarity pass produces `AIProvenanceFinding {file_path, line_start, line_end, suspected_source, source_license, similarity_score, ai_model}` → `scan_finding` (`finding_type="ai_provenance"`) and `component_license` (`detection_source="ai_inferred"`, low default confidence, `needs_review=True`). Never auto-blocks; surfaces for human review (this is the README's headline AI gap).

**Testing**:
- `Unit (mocked): high-similarity match to GPL source → finding with source_license=GPL-3.0-only, needs_review=True`
- `Unit: ai_inferred licence never overrides a declared licence in reconciliation`
- `Unit: low similarity → no finding`

#### 8.4 — Conflict-resolution & attribution generation

**What**: Recommend the minimal dependency swaps to resolve licence conflicts, and generate attribution/disclosure notices for copyleft obligations.

**Design**:
- `lcm/ai/remediation.py`: `suggest(conflicts) -> list[Remediation{action, alternative_purl, confidence, rationale}]`, written into `policy_violation.violation_detail.remediation_suggestions`.
- `lcm/ai/attribution.py`: `generate_notices(project_version_id) -> NoticeDocument` — assembles required attribution text, licence reproductions, and source-offer letters for all copyleft/notice-required components; exposed at `GET /v1/project-versions/{id}/attribution`.

**Testing**:
- `Unit (mocked): GPL dep with permissive alternative → remediation suggests the swap with rationale`
- `Unit: attribution notice includes every notice_required component's licence text`
- `Integration (real): GET /attribution returns a notice covering all copyleft components`

---

## Phase 9: Dependency Graph Projection & Conflict Analysis

### Purpose
Add Suggestion 4's graph capabilities as an optional read-side projection for transitive licence-propagation, conflict detection, and impact analysis — the queries that recursive CTEs handle poorly at depth. After this phase, "what is the shortest path through which GPL reaches my project?" and "which projects are affected if package X relicenses?" are answerable in milliseconds.

### Tasks

#### 9.1 — Apache AGE projection & sync

**What**: An Apache AGE graph projection synchronised from the relational system of record on scan completion.

**Design**: `lcm/graph/`. Nodes: `Package, Release, License, LicenseFamily, ProjectVersion`; edges: `DEPENDS_ON, LICENSED_UNDER, BELONGS_TO, COMPATIBLE_WITH, INCOMPATIBLE_WITH`. On scan completion, an idempotent `MERGE`-based sync writes dependency edges and licence associations (Suggestion 4 ingestion guidance). The licence-compatibility graph is bootstrapped once from the SPDX list + FSF compatibility guide.

**Testing**:
- `Integration (real, AGE): scan completion populates Release/DEPENDS_ON edges`
- `Integration: re-sync is idempotent (MERGE, no duplicate nodes)`
- `Fixture: compatibility graph seeded with ~400 licences`

#### 9.2 — Conflict, propagation & impact queries

**What**: Cypher-backed endpoints for transitive copyleft detection, GPL propagation paths, mutual-incompatibility detection, and reverse impact analysis.

**Design**: Implement Suggestion 4's queries 1–6 behind:
```
GET /v1/project-versions/{id}/copyleft-paths
GET /v1/project-versions/{id}/license-conflicts
GET /v1/licenses/{spdx}/impact            reverse: affected projects
```

**Testing**:
- `Integration (AGE): copyleft-paths returns dependency chains to strong-copyleft licences`
- `Integration: license-conflicts detects an INCOMPATIBLE_WITH pair in the tree`
- `Integration: impact query returns affected project versions with depth`

---

## Phase 10: Dashboard, Reporting & Continuous Monitoring

### Purpose
Deliver the human-facing surface that incumbents like FOSSology lack — a modern dashboard for compliance status, violation triage, NL-policy authoring, SBOM download, plus continuous licence-drift monitoring and alerting. After this phase the product is complete for legal, procurement, and DevSecOps consumers.

### Tasks

#### 10.1 — React dashboard

**What**: An SPA consuming the `/v1` API: project list with compliance status, violation triage (suppress with reason), licence inventory, SBOM download, and NL-policy authoring with the approval step.

**Design**: `web/` React + Vite + TS, TanStack Query, shadcn/ui. Views: Dashboard (status rollup), Project detail (inventory + dependency tree from graph endpoints), Violations (triage + suppress), Policies (NL author → review generated conditions → activate), SBOM (format selector + download), Attribution (notice preview). OIDC login (Phase 6.1).

**Testing**:
- `Vitest: violation triage renders block/warn/info badges by severity`
- `Vitest: suppress dialog requires a reason before submit`
- `Vitest (mocked API): NL-policy view shows generated conditions and gates activation behind approve`
- `E2E (Playwright): login → open project → download CycloneDX SBOM`

#### 10.2 — Continuous licence-drift monitoring & alerting

**What**: Scheduled re-scans that detect when a dependency silently changes its licence between versions and raise alerts.

**Design**: `lcm/scanning/drift.py` + a Celery beat schedule. Compares the latest scan's resolved licences against the prior scan for the same project (the README/Suggestion-2 drift feature); a change emits a `scan_finding` (`finding_type="license_drift"`) and dispatches alerts via configurable channels (`webhook`, `email`, `slack`) from `organization.settings`. Severity escalates when drift moves a component into a stricter family.

**Testing**:
- `Unit: express MIT→GPL-3.0-only between scans → drift finding severity=high`
- `Unit: patch bump with same licence → no finding`
- `Integration (mocked): drift finding dispatches a webhook alert with the diff`
- `Integration (real): beat schedule enqueues drift scan for monitored projects`

#### 10.3 — Compliance reporting & OpenChain conformance

**What**: Exportable compliance reports (PDF/CSV) for legal/procurement and an OpenChain (ISO/IEC 5230) conformance summary.

**Design**: `lcm/reporting/`. Reports aggregate from the relational store (Suggestion 4 caveat: reporting reads relational, not graph): licence inventory, violation history, suppression log (from `audit_log`), SBOM references. `GET /v1/reports/openchain` maps platform capabilities to the 13 OpenChain requirements with evidence links.

**Testing**:
- `Integration (real): CSV report lists every component with licence, family, source`
- `Unit: suppression log in report sourced from audit_log (complete trail)`
- `Unit: OpenChain report enumerates all 13 requirements with pass/gap`

---

## Phase Summary & Dependencies

```
Phase 1: Foundation & Domain Primitives        ─── required by everything
    │
Phase 2: Dependency Ingestion & Registry       ─── requires P1
    │
Phase 3: Licence Detection & Enrichment         ─── requires P2   (core value)
    │
Phase 4: Policy Engine & Compliance Eval        ─── requires P3   (core value)
    │
    ├── Phase 5: SBOM Generation                ─── requires P3 (parallel with P4)
    │
Phase 6: API, Auth & Async Orchestration        ─── requires P4 + P5
    │
    ├── Phase 7: CI/CD Integration & Gates      ─── requires P6 (parallel with P8)
    ├── Phase 8: AI-Native Compliance           ─── requires P4/P6 (parallel with P7)
    │
Phase 9: Graph Projection & Conflict Analysis   ─── requires P4 (optional; parallel after P6)
    │
Phase 10: Dashboard, Reporting & Monitoring     ─── requires P6 (graph views need P9)
```

**Parallelism opportunities:**
- **Phase 5 (SBOM)** can be built concurrently with **Phase 4 (Policy)** once Phase 3 lands — both consume the licence inventory independently.
- **Phase 7 (CI/CD)** and **Phase 8 (AI)** can be developed concurrently after Phase 6.
- **Phase 9 (Graph)** is optional and can be deferred or built in parallel with Phase 7/8; only Phase 10's graph-backed views depend on it.

**Scope mapping to features.md:** MVP (P1–P7) = scanning, detection, policy, SBOM, CI/CD, reporting. v1.1 (P8 partial + P10.2) = multi-language (P2), vulnerability hooks, custom policies, alerting, remediation. Backlog (P9 + P8 advanced + P10.3) = advanced analytics, conflict graphs, substitution recommendations.

---

## Definition of Done (per phase)

A phase is complete only when all of the following hold:

1. All tasks in the phase are implemented.
2. All unit and mocked-integration tests pass; real-integration tests pass under `testcontainers` (Postgres/Redis, and AGE for Phase 9).
3. `ruff check` and `ruff format --check` pass.
4. `mypy --strict` passes for new/changed modules.
5. `docker compose build` succeeds; the affected service starts and `/health` is green.
6. The phase's headline capability works end-to-end (the phase's E2E test passes).
7. New configuration options are documented in `config.py` and the README env table.
8. New API endpoints appear in the auto-generated OpenAPI 3.1 spec and return RFC 9457 problem+json on error.
9. New/changed tables have an Alembic migration that upgrades and downgrades cleanly.
10. JSONB columns introduced or modified have a corresponding Pydantic shape model and validation at the application boundary.
11. State-changing operations write an `audit_log` entry (compliance audit-trail requirement).
12. The repository remains REUSE-compliant (every new source file carries an `SPDX-License-Identifier`).
```
