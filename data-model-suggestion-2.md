# Data Model Suggestion 2: Event-Sourced / CQRS Approach

> Project: License Compliance Manager (Candidate #296)
> Approach: Event Sourcing with Command Query Responsibility Segregation (CQRS)

---

## Summary

An event-sourced architecture where every state change in the compliance domain is captured as an immutable event in an append-only event store. The current state of projects, components, licenses, policies, and compliance status is derived by replaying events into materialized read models (projections) optimized for specific query patterns. This approach is particularly compelling for license compliance because it provides a complete, tamper-evident audit trail of every compliance decision, license detection, policy change, and scan result -- precisely what regulators and legal teams require.

---

## Key Entities and Relationships

### Architecture Overview

```
                    Commands                          Events
                       │                                │
                       ▼                                ▼
              ┌────────────────┐              ┌─────────────────┐
  API ───────►│ Command Handler │─────────────►│   Event Store    │
              └────────────────┘              │  (append-only)   │
                                              └────────┬────────┘
                                                       │
                                    ┌──────────────────┼──────────────────┐
                                    ▼                  ▼                  ▼
                           ┌──────────────┐   ┌──────────────┐   ┌──────────────┐
                           │  Compliance   │   │  Dependency   │   │   Reporting   │
                           │  Read Model   │   │  Graph View   │   │   Read Model  │
                           │ (PostgreSQL)  │   │   (Neo4j /    │   │  (ClickHouse) │
                           │              │   │  PostgreSQL)  │   │              │
                           └──────────────┘   └──────────────┘   └──────────────┘
                                    ▲                  ▲                  ▲
                                    │                  │                  │
                              Query API          Graph Queries      Analytics API
```

### Event Store Schema

```sql
-- =============================================================
-- EVENT STORE (the single source of truth)
-- =============================================================

CREATE TABLE event_store (
    event_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    stream_id       UUID NOT NULL,                 -- aggregate root ID
    stream_type     VARCHAR(64) NOT NULL,          -- Project, Component, Policy, ScanJob
    event_type      VARCHAR(128) NOT NULL,         -- e.g. LicenseDetected, PolicyViolationRaised
    event_version   INTEGER NOT NULL,              -- position within stream
    payload         JSONB NOT NULL,                -- event data
    metadata        JSONB,                         -- correlation_id, causation_id, user_id
    occurred_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (stream_id, event_version)
);

CREATE INDEX idx_event_store_stream ON event_store (stream_id, event_version);
CREATE INDEX idx_event_store_type ON event_store (event_type, occurred_at);
CREATE INDEX idx_event_store_occurred ON event_store (occurred_at);

-- =============================================================
-- SNAPSHOT STORE (optional, for performance)
-- =============================================================

CREATE TABLE snapshot_store (
    stream_id       UUID PRIMARY KEY,
    stream_type     VARCHAR(64) NOT NULL,
    snapshot_data   JSONB NOT NULL,
    snapshot_version INTEGER NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

### Domain Events Catalogue

```
── Project Aggregate ──────────────────────────────────────────
  ProjectCreated          { name, org_id, repo_url }
  ProjectVersionAdded     { version_tag, commit_sha, branch }
  ProjectArchived         { reason }

── Component Aggregate ────────────────────────────────────────
  ComponentDiscovered     { package_url, ecosystem, name, version }
  LicenseDetected         { component_version_id, spdx_id, detection_source, confidence, file_path }
  LicenseChanged          { component_version_id, old_spdx_id, new_spdx_id, reason }
  LicenseOverridden       { component_version_id, concluded_spdx_id, overridden_by, justification }
  VulnerabilityAssociated { component_version_id, cve_id, severity, cvss }
  VulnerabilityDismissed  { component_version_id, cve_id, dismissed_by, reason }

── Dependency Aggregate ───────────────────────────────────────
  DependencyAdded         { project_version_id, parent_purl, child_purl, scope, is_direct }
  DependencyRemoved       { project_version_id, parent_purl, child_purl }
  TransitiveLicenseConflictDetected { path[], conflicting_licenses[] }

── Policy Aggregate ───────────────────────────────────────────
  PolicyCreated           { name, org_id, severity, conditions[] }
  PolicyUpdated           { name, changes[] }
  PolicyActivated         { policy_id }
  PolicyDeactivated       { policy_id, reason }
  PolicyConditionAdded    { subject, operator, value }
  PolicyConditionRemoved  { condition_id }

── Scan Aggregate ─────────────────────────────────────────────
  ScanStarted             { project_version_id, trigger_source }
  ScanCompleted           { components_found, licenses_detected, violations_count, duration_ms }
  ScanFailed              { error_message }

── Compliance Aggregate ───────────────────────────────────────
  PolicyEvaluated         { project_version_id, policy_id, result }
  PolicyViolationRaised   { component_purl, license_spdx_id, policy_name, severity }
  PolicyViolationSuppressed { violation_id, suppressed_by, justification, expires_at }
  PolicyViolationUnsuppressed { violation_id, reason }
  ComplianceStatusChanged { project_version_id, old_status, new_status }

── SBOM Aggregate ─────────────────────────────────────────────
  SBOMGenerated           { project_version_id, format, serial_number, component_count }
  SBOMExported            { sbom_id, recipient, export_format }

── AI Compliance Aggregate ────────────────────────────────────
  AICodeProvenanceDetected { file_path, suspected_source, license_obligation, confidence }
  NLPolicyTranslated      { natural_language_input, generated_conditions[], approved_by }
  AttributionNoticeGenerated { project_version_id, copyleft_components[], notice_text }
```

### Read Model Projections (Materialized Views)

```sql
-- =============================================================
-- COMPLIANCE STATUS PROJECTION
-- =============================================================

CREATE TABLE rm_project_compliance (
    project_version_id  UUID PRIMARY KEY,
    project_name        VARCHAR(255),
    version_tag         VARCHAR(128),
    organization_id     UUID,
    total_components     INTEGER DEFAULT 0,
    total_licenses       INTEGER DEFAULT 0,
    violation_count      INTEGER DEFAULT 0,
    suppressed_count     INTEGER DEFAULT 0,
    compliance_status    VARCHAR(32),               -- compliant, non_compliant, warning
    last_scan_at         TIMESTAMPTZ,
    last_evaluated_at    TIMESTAMPTZ,
    updated_at           TIMESTAMPTZ DEFAULT now()
);

-- =============================================================
-- LICENSE INVENTORY PROJECTION
-- =============================================================

CREATE TABLE rm_license_inventory (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_version_id      UUID NOT NULL,
    component_purl          VARCHAR(512),
    component_name          VARCHAR(255),
    component_version       VARCHAR(128),
    spdx_id                 VARCHAR(128),
    license_family          VARCHAR(64),
    detection_source        VARCHAR(64),
    confidence              NUMERIC(5,4),
    is_direct_dependency    BOOLEAN,
    dependency_depth        INTEGER,
    has_active_violation    BOOLEAN DEFAULT FALSE
);

CREATE INDEX idx_rm_license_inv_project ON rm_license_inventory (project_version_id);
CREATE INDEX idx_rm_license_inv_spdx ON rm_license_inventory (spdx_id);

-- =============================================================
-- POLICY VIOLATION PROJECTION
-- =============================================================

CREATE TABLE rm_active_violations (
    violation_id            UUID PRIMARY KEY,
    project_version_id      UUID NOT NULL,
    policy_name             VARCHAR(255),
    policy_severity         VARCHAR(16),
    component_purl          VARCHAR(512),
    license_spdx_id         VARCHAR(128),
    detail                  TEXT,
    is_suppressed           BOOLEAN DEFAULT FALSE,
    suppressed_by           VARCHAR(255),
    suppressed_reason       TEXT,
    raised_at               TIMESTAMPTZ,
    last_updated_at         TIMESTAMPTZ
);

-- =============================================================
-- AUDIT TRAIL PROJECTION (optimized for compliance reporting)
-- =============================================================

CREATE TABLE rm_audit_trail (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    entity_type         VARCHAR(64),
    entity_id           UUID,
    action              VARCHAR(128),
    actor               VARCHAR(255),
    detail              JSONB,
    occurred_at         TIMESTAMPTZ
);

CREATE INDEX idx_rm_audit_entity ON rm_audit_trail (entity_type, entity_id, occurred_at);
```

---

## Pros

- **Complete audit trail**: Every compliance decision, license detection, policy change, and suppression is permanently recorded as an immutable event. This is precisely what auditors, legal teams, and regulators need. The system can answer "what was the compliance status of project X at any point in the past?" by replaying events up to that timestamp.
- **Temporal queries**: "When did this copyleft license first appear in our dependency tree?" and "Who approved suppressing this GPL violation and when?" are trivially answerable. This is extremely valuable in legal proceedings and regulatory audits.
- **License drift detection**: By comparing event streams over time, the system can detect when a dependency's license changes between versions -- a key differentiating feature described in the project README.
- **Decoupled read/write scaling**: Scan ingestion (writes) and compliance dashboard queries (reads) scale independently. CI/CD pipelines write events at high throughput without impacting dashboard query latency.
- **Multiple read model optimizations**: Different projections can be optimized for different consumers: a PostgreSQL projection for the compliance dashboard, a graph projection for dependency visualization, and an analytics projection for trend reporting.
- **Natural fit for compliance**: Compliance is inherently about documenting decisions and their justifications over time. Event sourcing makes this a first-class architectural concern rather than an afterthought logging layer.
- **Rebuild and replay**: If a new compliance regulation requires reanalyzing historical data, the event stream can be replayed through new projections without losing any information.

## Cons

- **Operational complexity**: Event sourcing requires managing the event store, projection rebuilders, eventual consistency between write and read models, and idempotent event handlers. This is significantly more infrastructure than a simple CRUD application.
- **Eventual consistency**: Read models are not immediately consistent with the event store. A CI/CD pipeline that writes a scan result and then immediately queries compliance status may see stale data. This requires careful UX design and possibly synchronous projections for critical paths.
- **Learning curve**: The development team needs to think in terms of events and commands rather than CRUD operations. Domain modeling is more rigorous, which slows initial development.
- **Event schema evolution**: As the domain evolves, event schemas change. Old events must remain deserializable. This requires careful versioning (upcasting) strategies from day one.
- **Storage growth**: The event store grows without bound. While this is the point (complete history), it requires a strategy for archival or cold storage of very old events, along with snapshots to avoid slow aggregate rehydration.
- **Complex queries**: Ad-hoc queries that span multiple aggregates (e.g., "show all GPL violations across all projects") require either pre-built projections or a dedicated query service. You cannot simply JOIN tables as in a relational model.
- **Overkill for MVP**: The additional complexity may not be justified in the early stages of the product when the team is still discovering the domain. Consider starting with Suggestion 1 or 3 and migrating to event sourcing for the audit-critical paths once the domain stabilizes.

---

## Technology Recommendations

| Layer | Technology | Rationale |
|-------|-----------|-----------|
| Event Store | EventStoreDB or PostgreSQL (with event_store table) | EventStoreDB is purpose-built; PostgreSQL works well for smaller scale |
| Command/Event Bus | Apache Kafka or NATS JetStream | Durable event streaming for projection rebuilds and cross-service communication |
| Compliance Read Model | PostgreSQL 16+ | Relational projections for policy evaluation and violation tracking |
| Analytics Read Model | ClickHouse or TimescaleDB | Time-series optimized for compliance trend analysis and metrics |
| Dependency Graph Read Model | PostgreSQL (with recursive CTEs) or Neo4j | Graph projection for transitive license conflict detection |
| Snapshots | PostgreSQL JSONB | Store aggregate snapshots to avoid replaying long event streams |
| Framework | Axon Framework (Java), Marten (C#/.NET), or custom (Python/TypeScript) | Axon and Marten provide production-grade ES/CQRS infrastructure |

---

## Migration and Scaling Considerations

- **Start hybrid**: Implement event sourcing for the audit-critical aggregates (Policy, Compliance, Scan) while using standard CRUD for less audit-sensitive data (Organization, Project metadata). Migrate additional aggregates to event sourcing as the domain matures.
- **Projection rebuild strategy**: Every projection must be rebuildable from the event stream. Maintain a projection version number and a rebuild mechanism that can reconstruct any read model from scratch when its schema changes.
- **Event store partitioning**: Partition the event store by `stream_type` and time range. Archive events older than the regulatory retention period (typically 5-7 years for compliance data) to cold storage (S3/GCS) while keeping them accessible for replay.
- **Idempotent event handlers**: All projection updaters must be idempotent to handle at-least-once delivery. Use the `event_id` as a deduplication key.
- **Synchronous projections for CI/CD**: The CI/CD enforcement gate cannot tolerate eventual consistency. Implement a synchronous projection that updates the compliance status read model within the same transaction as the event write for the scan-to-policy-evaluation path.
- **Event versioning**: Adopt an upcasting strategy from the start. When an event schema changes, write an upcaster that transforms old event versions to the new format during deserialization. Never delete or modify events in the store.
- **Migration from relational**: If starting with Suggestion 1, the migration path is to introduce an event store alongside the existing database, dual-write during a transition period, build projections that replace direct relational queries, and eventually retire the relational writes while keeping the relational read models.
