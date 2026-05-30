# Data Model Suggestion 1: Normalized Relational (PostgreSQL)

> Project: License Compliance Manager (Candidate #296)
> Approach: Traditional normalized relational schema using PostgreSQL

---

## Summary

A fully normalized relational schema built on PostgreSQL, modeled after the data patterns used by OWASP Dependency-Track and similar production SCA platforms. Every entity has its own table with proper foreign key constraints, enforcing referential integrity across the entire compliance domain. This approach prioritizes data consistency, mature tooling, and SQL-based querying for policy enforcement and reporting.

---

## Key Entities and Relationships

### Entity-Relationship Overview

```
Organization ──< Project ──< ProjectVersion ──< ProjectComponent
                                                      │
                                                      ▼
                                               Component ──< ComponentVersion
                                                      │              │
                                                      ▼              ▼
                                               ComponentLicense   Vulnerability
                                                      │
                                                      ▼
                                                   License
                                                      │
                                                      ▼
                                              LicenseFamily
                                              
Policy ──< PolicyRule ──< PolicyCondition
  │
  ▼
PolicyEvaluation ──< PolicyViolation

ScanJob ──< ScanResult
  │
  ▼
SBOM ──< SBOMComponent
```

### Core Schema

```sql
-- =============================================================
-- ORGANIZATION & PROJECT HIERARCHY
-- =============================================================

CREATE TABLE organization (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            VARCHAR(255) NOT NULL,
    slug            VARCHAR(128) NOT NULL UNIQUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE project (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organization(id),
    name            VARCHAR(255) NOT NULL,
    slug            VARCHAR(128) NOT NULL,
    description     TEXT,
    repository_url  VARCHAR(512),
    default_branch  VARCHAR(128) DEFAULT 'main',
    is_archived     BOOLEAN DEFAULT FALSE,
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
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, version_tag)
);

-- =============================================================
-- COMPONENT & LICENSE REGISTRY
-- =============================================================

CREATE TABLE license (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    spdx_id         VARCHAR(128) UNIQUE,          -- e.g. "MIT", "GPL-3.0-only"
    name            VARCHAR(512) NOT NULL,
    family          VARCHAR(64),                   -- permissive, weak-copyleft, strong-copyleft, proprietary
    osi_approved    BOOLEAN DEFAULT FALSE,
    fsf_libre       BOOLEAN DEFAULT FALSE,
    is_deprecated   BOOLEAN DEFAULT FALSE,
    full_text       TEXT,
    reference_url   VARCHAR(512),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE component (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    package_url     VARCHAR(512) UNIQUE,           -- pkg:npm/express@4.18.2
    ecosystem       VARCHAR(64) NOT NULL,          -- npm, pypi, maven, cargo, etc.
    group_id        VARCHAR(255),                  -- maven group, npm scope
    name            VARCHAR(255) NOT NULL,
    description     TEXT,
    homepage_url    VARCHAR(512),
    source_url      VARCHAR(512),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE component_version (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    component_id    UUID NOT NULL REFERENCES component(id),
    version         VARCHAR(128) NOT NULL,
    package_url     VARCHAR(512) UNIQUE,
    release_date    DATE,
    is_deprecated   BOOLEAN DEFAULT FALSE,
    checksum_sha256 VARCHAR(64),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (component_id, version)
);

CREATE TABLE component_license (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    component_version_id UUID NOT NULL REFERENCES component_version(id),
    license_id          UUID NOT NULL REFERENCES license(id),
    detection_source    VARCHAR(64) NOT NULL,      -- declared, observed, concluded
    confidence          NUMERIC(5,4),              -- 0.0000 to 1.0000
    file_path           VARCHAR(512),              -- where license was detected
    spdx_expression     VARCHAR(512),              -- e.g. "MIT OR Apache-2.0"
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (component_version_id, license_id, detection_source)
);

-- =============================================================
-- DEPENDENCY GRAPH
-- =============================================================

CREATE TABLE dependency (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    parent_component_version_id UUID NOT NULL REFERENCES component_version(id),
    child_component_version_id  UUID NOT NULL REFERENCES component_version(id),
    scope                   VARCHAR(32),           -- runtime, dev, test, optional
    is_direct               BOOLEAN DEFAULT TRUE,
    depth                   INTEGER DEFAULT 1,
    UNIQUE (parent_component_version_id, child_component_version_id, scope)
);

CREATE TABLE project_component (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_version_id      UUID NOT NULL REFERENCES project_version(id),
    component_version_id    UUID NOT NULL REFERENCES component_version(id),
    is_direct               BOOLEAN DEFAULT TRUE,
    scope                   VARCHAR(32),
    introduced_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_version_id, component_version_id)
);

-- =============================================================
-- VULNERABILITY INTEGRATION
-- =============================================================

CREATE TABLE vulnerability (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source          VARCHAR(64) NOT NULL,          -- NVD, GHSA, OSV, BDSA
    source_id       VARCHAR(128) NOT NULL,         -- CVE-2024-1234
    title           VARCHAR(512),
    description     TEXT,
    severity        VARCHAR(16),                   -- critical, high, medium, low, none
    cvss_score      NUMERIC(3,1),
    published_at    TIMESTAMPTZ,
    updated_at      TIMESTAMPTZ,
    UNIQUE (source, source_id)
);

CREATE TABLE component_vulnerability (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    component_version_id    UUID NOT NULL REFERENCES component_version(id),
    vulnerability_id        UUID NOT NULL REFERENCES vulnerability(id),
    fixed_in_version        VARCHAR(128),
    status                  VARCHAR(32) DEFAULT 'affected', -- affected, not_affected, fixed
    UNIQUE (component_version_id, vulnerability_id)
);

-- =============================================================
-- POLICY ENGINE
-- =============================================================

CREATE TABLE policy (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organization(id),
    name            VARCHAR(255) NOT NULL,
    description     TEXT,
    severity        VARCHAR(16) NOT NULL DEFAULT 'warn', -- block, warn, info
    is_active       BOOLEAN DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE policy_condition (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    policy_id       UUID NOT NULL REFERENCES policy(id),
    subject         VARCHAR(64) NOT NULL,          -- license_family, spdx_id, ecosystem, component_name
    operator        VARCHAR(32) NOT NULL,          -- is, is_not, matches, contains
    value           VARCHAR(512) NOT NULL,         -- e.g. "strong-copyleft"
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE policy_evaluation (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_version_id  UUID NOT NULL REFERENCES project_version(id),
    policy_id           UUID NOT NULL REFERENCES policy(id),
    result              VARCHAR(16) NOT NULL,      -- pass, fail, warn
    evaluated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE policy_violation (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    policy_evaluation_id    UUID NOT NULL REFERENCES policy_evaluation(id),
    component_version_id    UUID NOT NULL REFERENCES component_version(id),
    license_id              UUID REFERENCES license(id),
    violation_detail        TEXT,
    suppressed              BOOLEAN DEFAULT FALSE,
    suppressed_by           UUID,
    suppressed_reason       TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =============================================================
-- SBOM GENERATION
-- =============================================================

CREATE TABLE sbom (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_version_id  UUID NOT NULL REFERENCES project_version(id),
    format              VARCHAR(32) NOT NULL,      -- spdx-2.3, spdx-3.0, cyclonedx-1.7
    serial_number       VARCHAR(128),
    spec_version        VARCHAR(16),
    document_content    TEXT,                       -- serialised SBOM
    generated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =============================================================
-- SCAN JOBS
-- =============================================================

CREATE TABLE scan_job (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_version_id  UUID NOT NULL REFERENCES project_version(id),
    trigger_source      VARCHAR(64) NOT NULL,      -- ci_cd, manual, scheduled
    status              VARCHAR(32) NOT NULL DEFAULT 'pending',
    started_at          TIMESTAMPTZ,
    completed_at        TIMESTAMPTZ,
    error_message       TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE scan_finding (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_job_id     UUID NOT NULL REFERENCES scan_job(id),
    finding_type    VARCHAR(32) NOT NULL,           -- license_detected, vulnerability, policy_violation
    file_path       VARCHAR(512),
    line_start      INTEGER,
    line_end        INTEGER,
    detail          TEXT,
    severity        VARCHAR(16),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

---

## Pros

- **Referential integrity**: Foreign key constraints guarantee data consistency across the full dependency-to-license-to-policy chain. Invalid or orphaned records are structurally impossible.
- **Mature ecosystem**: PostgreSQL has decades of production hardening, extensive tooling (pg_dump, pgAdmin, Alembic/Flyway/Liquibase for migrations), and broad ORM support (SQLAlchemy, TypeORM, Prisma, Drizzle).
- **Strong query capabilities**: Complex policy evaluation queries (e.g., "find all transitive dependencies with strong-copyleft licenses in production scope") can be expressed as standard SQL with JOINs and CTEs.
- **ACID compliance**: Critical for a compliance tool where audit accuracy is non-negotiable. Transactions ensure that scan results, policy evaluations, and SBOM generation are atomically consistent.
- **Proven at scale in SCA tools**: OWASP Dependency-Track, FOSSology, and other production SCA tools use PostgreSQL successfully. The data patterns are well-understood.
- **Regulatory reporting**: SQL-based reporting is straightforward for generating NTIA-compliant SBOM exports and audit reports for legal teams.

## Cons

- **Rigid schema evolution**: Adding new component metadata fields, supporting new SBOM formats, or accommodating ecosystem-specific attributes requires schema migrations. This can slow iteration in early product stages.
- **Dependency graph traversal is expensive**: Recursive CTEs for transitive dependency resolution become slow at scale (thousands of components, depth > 10). PostgreSQL is not optimized for deep graph traversal.
- **License expression complexity**: SPDX license expressions like `(MIT OR Apache-2.0) AND BSD-3-Clause` are inherently tree-structured. Storing and evaluating them relationally requires either parsing into a separate expression tree table or treating them as opaque strings, losing queryability.
- **Data duplication across organizations**: Multi-tenant deployments may store the same open-source component and license data redundantly unless a shared component registry is carefully designed.
- **Limited flexibility for AI metadata**: AI-generated code provenance, training data attribution, and confidence scores map awkwardly onto rigid relational columns.

---

## Technology Recommendations

| Layer | Technology |
|-------|-----------|
| Database | PostgreSQL 16+ |
| Migrations | Flyway or Alembic (Python) / Prisma Migrate (TypeScript) |
| ORM | SQLAlchemy 2.0 (Python) or Drizzle ORM (TypeScript) |
| Connection pooling | PgBouncer for high-concurrency CI/CD scan workloads |
| Full-text search | PostgreSQL tsvector for license text search |
| Caching | Redis for policy evaluation result caching |

---

## Migration and Scaling Considerations

- **Partitioning**: The `scan_finding` and `policy_violation` tables will grow rapidly. Partition by `created_at` (monthly or quarterly) using PostgreSQL native partitioning to keep query performance stable.
- **Read replicas**: Policy evaluation queries and reporting dashboards should be directed to read replicas to avoid contending with CI/CD scan write traffic.
- **Component registry deduplication**: Maintain a single shared `component` / `component_version` registry across all organizations and tenants. Only `project_component` mappings are tenant-scoped.
- **Batch ingestion**: SBOM imports (CycloneDX/SPDX) can contain thousands of components. Use `COPY` or batch upserts rather than row-by-row inserts.
- **Index strategy**: Create composite indexes on `(component_id, version)`, `(project_version_id, component_version_id)`, and `(spdx_id)` for the most common query patterns. GIN indexes on any JSONB columns if the hybrid approach (Suggestion 3) is later adopted.
- **Migration path**: This schema can evolve into the hybrid approach (Suggestion 3) by adding JSONB columns for flexible metadata without restructuring core tables. It can also serve as the write-side store in an event-sourced architecture (Suggestion 2).
