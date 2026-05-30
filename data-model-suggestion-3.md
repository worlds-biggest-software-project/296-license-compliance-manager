# Data Model Suggestion 3: Hybrid Relational + JSONB/Document Approach

> Project: License Compliance Manager (Candidate #296)
> Approach: PostgreSQL with strategic JSONB columns for flexible metadata

---

## Summary

A pragmatic hybrid architecture that uses normalized relational tables for core entities (projects, components, licenses, policies) while leveraging PostgreSQL JSONB columns for semi-structured and rapidly evolving data: scan results, SBOM metadata, AI provenance signals, ecosystem-specific package attributes, and flexible policy conditions. This approach captures the referential integrity benefits of the relational model (Suggestion 1) while accommodating the schema variability inherent in a tool that must ingest data from dozens of package ecosystems, multiple SBOM standards (SPDX 2.3, SPDX 3.0, CycloneDX 1.7), and AI-generated code analysis -- without requiring constant schema migrations.

---

## Key Entities and Relationships

### Design Philosophy

The schema follows a clear rule: **structured columns for data that is queried, joined, or constrained; JSONB for data that is stored, displayed, or varies by context.** GIN indexes on JSONB columns provide performant querying when needed, while the relational backbone ensures data integrity for compliance-critical relationships.

```
┌─────────────────────────────────────────────────────────────┐
│                     PostgreSQL 16+                          │
│                                                             │
│  ┌───────────────┐    ┌───────────────┐    ┌─────────────┐ │
│  │  Relational   │    │  JSONB Fields  │    │ GIN Indexes │ │
│  │  (structured) │    │  (flexible)    │    │ (queryable) │ │
│  │               │    │               │    │             │ │
│  │ • PKs / FKs   │    │ • ecosystem   │    │ • metadata  │ │
│  │ • spdx_id     │    │   metadata    │    │ • attrs     │ │
│  │ • purl        │    │ • scan detail │    │ • findings  │ │
│  │ • policy refs │    │ • SBOM raw    │    │             │ │
│  │ • audit cols  │    │ • AI signals  │    │             │ │
│  └───────────────┘    └───────────────┘    └─────────────┘ │
└─────────────────────────────────────────────────────────────┘
```

### Core Schema

```sql
-- =============================================================
-- ORGANIZATION & PROJECT (relational core)
-- =============================================================

CREATE TABLE organization (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            VARCHAR(255) NOT NULL,
    slug            VARCHAR(128) NOT NULL UNIQUE,
    settings        JSONB DEFAULT '{}',            -- org-level config, notification prefs
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE project (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organization(id),
    name            VARCHAR(255) NOT NULL,
    slug            VARCHAR(128) NOT NULL,
    repository_url  VARCHAR(512),
    default_branch  VARCHAR(128) DEFAULT 'main',
    is_archived     BOOLEAN DEFAULT FALSE,
    tags            JSONB DEFAULT '[]',            -- flexible tagging: ["frontend", "customer-facing"]
    integrations    JSONB DEFAULT '{}',            -- CI/CD config: { "github_actions": {...}, "gitlab_ci": {...} }
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, slug)
);

CREATE TABLE project_version (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id      UUID NOT NULL REFERENCES project(id),
    version_tag     VARCHAR(128) NOT NULL,
    commit_sha      VARCHAR(64),
    branch          VARCHAR(128),
    is_release      BOOLEAN DEFAULT FALSE,
    build_metadata  JSONB DEFAULT '{}',            -- CI job ID, pipeline URL, build env
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, version_tag)
);

-- =============================================================
-- COMPONENT REGISTRY (relational + JSONB for ecosystem metadata)
-- =============================================================

CREATE TABLE component (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    package_url     VARCHAR(512) UNIQUE,           -- canonical purl
    ecosystem       VARCHAR(64) NOT NULL,          -- npm, pypi, maven, cargo, nuget, go
    group_id        VARCHAR(255),
    name            VARCHAR(255) NOT NULL,
    description     TEXT,
    homepage_url    VARCHAR(512),
    source_url      VARCHAR(512),
    -- Ecosystem-specific metadata varies wildly between npm, maven, pypi, etc.
    -- Rather than creating per-ecosystem tables, store flexible attrs here.
    ecosystem_metadata JSONB DEFAULT '{}',
    /*
      Examples:
      npm:   { "scope": "@angular", "dist_tags": {"latest": "17.0.0"}, "engines": {"node": ">=18"} }
      maven: { "group_id": "org.apache.commons", "packaging": "jar", "parent_pom": "..." }
      pypi:  { "requires_python": ">=3.9", "classifiers": [...], "yanked": false }
      cargo: { "edition": "2021", "features": {"default": ["std"]} }
    */
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_component_ecosystem_meta ON component USING gin (ecosystem_metadata);

CREATE TABLE component_version (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    component_id    UUID NOT NULL REFERENCES component(id),
    version         VARCHAR(128) NOT NULL,
    package_url     VARCHAR(512) UNIQUE,
    release_date    DATE,
    is_deprecated   BOOLEAN DEFAULT FALSE,
    checksums       JSONB DEFAULT '{}',            -- { "sha256": "abc...", "sha512": "def...", "md5": "..." }
    extra_metadata  JSONB DEFAULT '{}',            -- version-specific attrs that vary by ecosystem
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (component_id, version)
);

-- =============================================================
-- LICENSE (relational core + JSONB for supplementary data)
-- =============================================================

CREATE TABLE license (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    spdx_id         VARCHAR(128) UNIQUE,
    name            VARCHAR(512) NOT NULL,
    family          VARCHAR(64),                   -- permissive, weak-copyleft, strong-copyleft, proprietary
    osi_approved    BOOLEAN DEFAULT FALSE,
    fsf_libre       BOOLEAN DEFAULT FALSE,
    is_deprecated   BOOLEAN DEFAULT FALSE,
    reference_url   VARCHAR(512),
    -- Obligations and permissions vary per license and are semi-structured
    obligations     JSONB DEFAULT '{}',
    /*
      {
        "notice_required": true,
        "source_disclosure": false,
        "patent_grant": true,
        "modification_disclosure": false,
        "copyleft_scope": null,
        "network_use_triggers": false,
        "compatible_with": ["MIT", "BSD-2-Clause", "Apache-2.0"],
        "incompatible_with": ["GPL-2.0-only"]
      }
    */
    full_text       TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE component_license (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    component_version_id    UUID NOT NULL REFERENCES component_version(id),
    license_id              UUID NOT NULL REFERENCES license(id),
    detection_source        VARCHAR(64) NOT NULL,  -- declared, observed, concluded, ai_inferred
    confidence              NUMERIC(5,4),
    spdx_expression         VARCHAR(512),
    -- Detection details are highly variable: file path, line range, snippet hash, AI model used
    detection_detail        JSONB DEFAULT '{}',
    /*
      {
        "file_path": "LICENSE",
        "line_start": 1,
        "line_end": 21,
        "snippet_hash": "sha256:abc...",
        "matched_template": "MIT-template-v1",
        "ai_model": null
      }
      -- or for AI-detected:
      {
        "file_path": "src/utils/parser.ts",
        "line_start": 45,
        "line_end": 89,
        "ai_model": "claude-opus-4-6",
        "suspected_training_source": "github.com/foo/bar",
        "confidence_explanation": "Code structure matches GPL-licensed project with 94% similarity"
      }
    */
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (component_version_id, license_id, detection_source)
);

-- =============================================================
-- DEPENDENCY GRAPH
-- =============================================================

CREATE TABLE project_dependency (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_version_id      UUID NOT NULL REFERENCES project_version(id),
    component_version_id    UUID NOT NULL REFERENCES component_version(id),
    parent_component_version_id UUID REFERENCES component_version(id), -- NULL = direct dep
    is_direct               BOOLEAN DEFAULT TRUE,
    scope                   VARCHAR(32),           -- runtime, dev, test, optional, peer
    depth                   INTEGER DEFAULT 0,
    resolved_licenses       JSONB DEFAULT '[]',    -- denormalized: [{"spdx_id": "MIT", "family": "permissive"}]
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_version_id, component_version_id, parent_component_version_id)
);

-- =============================================================
-- POLICY ENGINE (relational structure, JSONB conditions)
-- =============================================================

CREATE TABLE policy (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organization(id),
    name            VARCHAR(255) NOT NULL,
    description     TEXT,
    severity        VARCHAR(16) NOT NULL DEFAULT 'warn',
    is_active       BOOLEAN DEFAULT TRUE,
    -- Policy conditions as a flexible JSONB array allows complex, nested rules
    -- without a separate conditions table that would require many JOINs
    conditions      JSONB NOT NULL DEFAULT '[]',
    /*
      [
        {
          "subject": "license_family",
          "operator": "is",
          "value": "strong-copyleft",
          "scope": "runtime"
        },
        {
          "subject": "spdx_expression",
          "operator": "contains",
          "value": "AGPL",
          "applies_to_tags": ["customer-facing"]
        }
      ]
    */
    -- Natural language source for AI-translated policies
    nl_source       TEXT,                          -- "No GPL in customer-facing products"
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE policy_evaluation (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_version_id  UUID NOT NULL REFERENCES project_version(id),
    policy_id           UUID NOT NULL REFERENCES policy(id),
    result              VARCHAR(16) NOT NULL,
    -- Full evaluation details stored as JSONB for flexibility
    evaluation_detail   JSONB DEFAULT '{}',
    /*
      {
        "evaluated_components": 342,
        "matching_components": 3,
        "duration_ms": 1250,
        "engine_version": "1.4.0"
      }
    */
    evaluated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE policy_violation (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    policy_evaluation_id    UUID NOT NULL REFERENCES policy_evaluation(id),
    component_version_id    UUID NOT NULL REFERENCES component_version(id),
    license_id              UUID REFERENCES license(id),
    severity                VARCHAR(16),
    violation_detail        JSONB DEFAULT '{}',
    /*
      {
        "message": "GPL-3.0-only detected in runtime dependency",
        "dependency_path": ["pkg:npm/my-app@1.0.0", "pkg:npm/lib-a@2.0.0", "pkg:npm/gpl-lib@0.5.0"],
        "remediation_suggestions": [
          { "action": "replace", "alternative_purl": "pkg:npm/mit-alternative@1.2.0", "confidence": 0.87 }
        ]
      }
    */
    suppressed              BOOLEAN DEFAULT FALSE,
    suppression_detail      JSONB,                 -- { "by": "user@org.com", "reason": "...", "expires_at": "..." }
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =============================================================
-- SCAN JOBS & FINDINGS
-- =============================================================

CREATE TABLE scan_job (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_version_id  UUID NOT NULL REFERENCES project_version(id),
    trigger_source      VARCHAR(64) NOT NULL,
    status              VARCHAR(32) NOT NULL DEFAULT 'pending',
    -- Scan configuration and results vary by scan type
    config              JSONB DEFAULT '{}',        -- { "scanners": ["license", "vulnerability", "ai_provenance"], "depth": "full" }
    summary             JSONB DEFAULT '{}',        -- { "components_found": 342, "licenses_detected": 28, "violations": 5, "duration_ms": 45000 }
    started_at          TIMESTAMPTZ,
    completed_at        TIMESTAMPTZ,
    error_detail        JSONB,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE scan_finding (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_job_id     UUID NOT NULL REFERENCES scan_job(id),
    finding_type    VARCHAR(32) NOT NULL,
    severity        VARCHAR(16),
    -- Findings are inherently semi-structured: license findings, vulnerability findings,
    -- and AI provenance findings all have different shapes
    finding_data    JSONB NOT NULL,
    /*
      License finding:
      {
        "file_path": "node_modules/foo/LICENSE",
        "spdx_id": "GPL-3.0-only",
        "confidence": 0.9812,
        "detection_method": "template_match"
      }

      Vulnerability finding:
      {
        "cve_id": "CVE-2024-1234",
        "component_purl": "pkg:npm/foo@1.0.0",
        "severity": "high",
        "cvss": 8.1,
        "fixed_in": "1.0.1"
      }

      AI provenance finding:
      {
        "file_path": "src/parser.ts",
        "lines": [45, 89],
        "suspected_source": "github.com/bar/baz",
        "source_license": "GPL-2.0-only",
        "similarity_score": 0.94,
        "ai_model_used": "claude-opus-4-6"
      }
    */
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_scan_finding_type ON scan_finding (finding_type);
CREATE INDEX idx_scan_finding_data ON scan_finding USING gin (finding_data);

-- =============================================================
-- SBOM STORAGE
-- =============================================================

CREATE TABLE sbom (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_version_id  UUID NOT NULL REFERENCES project_version(id),
    format              VARCHAR(32) NOT NULL,      -- spdx-2.3, spdx-3.0, cyclonedx-1.7
    spec_version        VARCHAR(16),
    serial_number       VARCHAR(128),
    -- Store the full SBOM document as JSONB for lossless round-tripping
    -- and queryable access to any field
    document            JSONB NOT NULL,
    -- Extracted summary for quick dashboard access without parsing the full doc
    summary             JSONB DEFAULT '{}',
    /*
      {
        "component_count": 342,
        "license_count": 28,
        "has_vulnerabilities": true,
        "ntia_compliant": true,
        "missing_fields": []
      }
    */
    generated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =============================================================
-- AUDIT LOG
-- =============================================================

CREATE TABLE audit_log (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organization(id),
    actor           VARCHAR(255) NOT NULL,         -- user email or system identifier
    action          VARCHAR(128) NOT NULL,
    entity_type     VARCHAR(64),
    entity_id       UUID,
    before_state    JSONB,                         -- previous state snapshot
    after_state     JSONB,                         -- new state snapshot
    context         JSONB DEFAULT '{}',            -- IP, user agent, CI pipeline URL
    occurred_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_log_entity ON audit_log (entity_type, entity_id, occurred_at);
CREATE INDEX idx_audit_log_actor ON audit_log (actor, occurred_at);
```

---

## Pros

- **Best of both worlds**: Core compliance relationships (project -> component -> license -> policy) are protected by foreign key constraints, while ecosystem-specific metadata, scan findings, and AI provenance data use JSONB for maximum flexibility.
- **No migration for new ecosystems**: When adding support for a new package ecosystem (e.g., Cargo, Hex, Pub), ecosystem-specific metadata goes into the `ecosystem_metadata` JSONB column. No schema migration required.
- **SBOM format agility**: Full SBOM documents stored as JSONB can be queried, validated, and re-exported without lossy relational decomposition. Supporting a new SBOM specification version (e.g., SPDX 3.1 or CycloneDX 1.8) does not require schema changes.
- **AI-native from the start**: AI provenance signals, confidence scores, similarity metrics, and suspected training data sources are naturally expressed as JSONB structures that can evolve as AI detection techniques improve.
- **Single database**: No need for a separate document store (MongoDB) or graph database. PostgreSQL handles both relational integrity and document flexibility, simplifying deployment and operations.
- **Queryable JSONB**: GIN indexes on JSONB columns enable queries like "find all components where ecosystem_metadata->>'requires_python' starts with '>=3.'" without sacrificing performance.
- **Practical migration path**: This approach is the most realistic MVP schema. It can evolve toward event sourcing (Suggestion 2) for audit-critical paths or incorporate a graph database (Suggestion 4) for dependency analysis without restructuring the core schema.

## Cons

- **JSONB discipline required**: Without enforcement, JSONB columns become dumping grounds for unstructured data. The team must maintain JSON Schema validation at the application layer and document expected shapes for each JSONB column.
- **No referential integrity inside JSONB**: Foreign key relationships inside JSONB structures (e.g., a `dependency_path` array of purls in `violation_detail`) cannot be enforced by the database. Application-level validation is required.
- **Query complexity**: Queries that mix relational JOINs with JSONB path operators (`->`, `->>`, `@>`, `?`) are harder to write, read, and optimize than pure SQL. Developer onboarding takes longer.
- **Index maintenance**: GIN indexes on large JSONB columns consume significant disk space and slow write performance. Index strategy must be carefully tuned to index only the JSONB paths that are actually queried.
- **Type safety erosion**: JSONB columns bypass compile-time type checking in ORMs. Application code must handle type coercion and missing fields defensively. Consider using Zod (TypeScript) or Pydantic (Python) schemas to validate JSONB shapes at the application boundary.
- **Partial graph traversal limitation**: While better than pure relational for storing dependency paths, recursive queries through JSONB-encoded paths are still less efficient than a purpose-built graph database for deep transitive analysis.

---

## Technology Recommendations

| Layer | Technology | Rationale |
|-------|-----------|-----------|
| Database | PostgreSQL 16+ | Native JSONB support, GIN indexing, and partitioning |
| ORM | Drizzle ORM (TypeScript) or SQLAlchemy 2.0 (Python) | Both have mature JSONB support with type-safe query builders |
| JSONB Validation | Zod (TypeScript) or Pydantic (Python) | Enforce JSONB column schemas at the application boundary |
| Migrations | Prisma Migrate or Alembic | Handle both relational DDL and JSONB shape documentation |
| SBOM Parsing | CycloneDX libraries + SPDX tools | Parse and validate SBOM documents before storing as JSONB |
| Full-text Search | PostgreSQL tsvector + GIN | License text search without external search infrastructure |
| Caching | Redis | Cache policy evaluation results and frequently accessed component metadata |

---

## Migration and Scaling Considerations

- **JSONB column documentation**: Maintain a living document (or JSON Schema files in the repository) that defines the expected structure for every JSONB column. Generate TypeScript/Python types from these schemas for application-layer type safety.
- **Graduated indexing**: Start without GIN indexes on JSONB columns. Add them selectively as query patterns emerge in production. Over-indexing JSONB at launch wastes disk I/O on writes that may never be queried by path.
- **Partitioning strategy**: Partition `scan_finding` and `audit_log` by time range (monthly). Partition `sbom` by `project_id` if the table grows large from storing full SBOM documents.
- **SBOM document compression**: Full CycloneDX/SPDX documents can be large (10-50 MB for enterprise projects). Consider compressing the `document` JSONB column using PostgreSQL TOAST (automatic for values > 2 KB) and optionally offloading very large SBOMs to object storage (S3/GCS) with only a reference stored in the database.
- **Migration from pure relational (Suggestion 1)**: Add JSONB columns to existing tables. No destructive changes required. Gradually migrate rigid columns that have proven too inflexible (e.g., `scan_finding.detail TEXT` -> `scan_finding.finding_data JSONB`).
- **Migration toward event sourcing (Suggestion 2)**: The `audit_log` table is already a primitive event log. Promoting it to a proper event store and building projections from it is a natural evolution. The JSONB `before_state` / `after_state` columns provide the event payload structure.
- **Multi-tenancy**: Use row-level security (RLS) policies in PostgreSQL keyed on `organization_id`. The shared component/license registry remains accessible to all tenants while project-scoped data is isolated.
