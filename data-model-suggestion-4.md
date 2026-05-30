# Data Model Suggestion 4: Graph-Based (Neo4j / PostgreSQL AGE)

> Project: License Compliance Manager (Candidate #296)
> Approach: Graph database for dependency trees and license propagation analysis

---

## Summary

A graph-native architecture that models the entire software supply chain as a property graph, where packages, versions, licenses, vulnerabilities, projects, and policies are nodes connected by typed, directed edges representing dependencies, license associations, policy violations, and compatibility relationships. This approach is directly inspired by Google's GUAC (Graph for Understanding Artifact Composition) project and Neo4j's demonstrated success in software dependency analysis. The graph model is uniquely suited to the license compliance domain because the core analytical questions -- "does this transitive dependency chain introduce a copyleft obligation?", "what is the shortest path through which GPL propagates to my project?", "which single dependency swap eliminates all license conflicts?" -- are fundamentally graph traversal problems.

---

## Key Entities and Relationships

### Graph Model Overview

```
                    ┌──────────┐
                    │ Project  │
                    └────┬─────┘
                         │ HAS_VERSION
                         ▼
                    ┌──────────┐
                    │ Version  │
                    └────┬─────┘
                         │ DEPENDS_ON (direct)
                         ▼
     ┌──────────┐   ┌──────────┐   ┌──────────┐
     │ Package  │──►│ Release  │──►│ License  │
     └──────────┘   └────┬─────┘   └────┬─────┘
          HAS_RELEASE     │              │
                         │ DEPENDS_ON    │ BELONGS_TO
                         │ (transitive)  ▼
                         ▼         ┌──────────────┐
                    ┌──────────┐   │LicenseFamily │
                    │ Release  │   └──────────────┘
                    └────┬─────┘
                         │ LICENSED_UNDER
                         ▼
                    ┌──────────┐        ┌──────────────┐
                    │ License  │───────►│Compatibility │
                    └──────────┘        │    Edge      │
                         │              └──────────────┘
                         │ COMPATIBLE_WITH / INCOMPATIBLE_WITH
                         ▼
                    ┌──────────┐
                    │ License  │
                    └──────────┘
```

### Node Types (Labels)

```cypher
// =============================================================
// ORGANIZATION & PROJECT NODES
// =============================================================

(:Organization {
  id: "uuid",
  name: "Acme Corp",
  slug: "acme-corp",
  created_at: datetime()
})

(:Project {
  id: "uuid",
  name: "payment-service",
  slug: "payment-service",
  repository_url: "https://github.com/acme/payment-service",
  default_branch: "main",
  is_archived: false,
  tags: ["customer-facing", "pci-dss"]
})

(:ProjectVersion {
  id: "uuid",
  version_tag: "v2.4.1",
  commit_sha: "abc123def456",
  branch: "main",
  is_release: true,
  created_at: datetime()
})

// =============================================================
// PACKAGE & VERSION NODES
// =============================================================

(:Package {
  id: "uuid",
  ecosystem: "npm",
  name: "express",
  group_id: null,
  package_url: "pkg:npm/express",
  description: "Fast, unopinionated, minimalist web framework",
  homepage_url: "https://expressjs.com"
})

(:Release {
  id: "uuid",
  version: "4.18.2",
  package_url: "pkg:npm/express@4.18.2",
  release_date: date("2022-10-08"),
  checksum_sha256: "abc123...",
  is_deprecated: false
})

// =============================================================
// LICENSE NODES
// =============================================================

(:License {
  id: "uuid",
  spdx_id: "MIT",
  name: "MIT License",
  osi_approved: true,
  fsf_libre: true,
  is_deprecated: false,
  notice_required: true,
  source_disclosure: false,
  patent_grant: false,
  copyleft_scope: null,           // null, "file", "library", "program", "network"
  network_use_triggers: false
})

(:LicenseFamily {
  id: "uuid",
  name: "permissive",
  risk_level: "low",             // low, medium, high, critical
  description: "Permits use in proprietary software with minimal obligations"
})

// =============================================================
// VULNERABILITY NODES
// =============================================================

(:Vulnerability {
  id: "uuid",
  source: "NVD",
  source_id: "CVE-2024-1234",
  title: "Remote code execution in express",
  severity: "high",
  cvss_score: 8.1,
  published_at: datetime()
})

// =============================================================
// POLICY NODES
// =============================================================

(:Policy {
  id: "uuid",
  name: "No copyleft in customer-facing services",
  severity: "block",
  is_active: true,
  nl_source: "No GPL or AGPL licenses in customer-facing products; LGPL permitted in internal tools only"
})

(:PolicyCondition {
  id: "uuid",
  subject: "license_family",
  operator: "is",
  value: "strong-copyleft",
  scope: "runtime"
})

// =============================================================
// SCAN & COMPLIANCE NODES
// =============================================================

(:ScanJob {
  id: "uuid",
  trigger_source: "ci_cd",
  status: "completed",
  components_found: 342,
  licenses_detected: 28,
  violations: 5,
  duration_ms: 45000,
  started_at: datetime(),
  completed_at: datetime()
})

(:PolicyViolation {
  id: "uuid",
  severity: "block",
  message: "GPL-3.0-only detected in runtime dependency chain",
  is_suppressed: false,
  raised_at: datetime()
})

(:SBOM {
  id: "uuid",
  format: "cyclonedx-1.7",
  serial_number: "urn:uuid:...",
  component_count: 342,
  generated_at: datetime()
})
```

### Relationship Types (Edges)

```cypher
// =============================================================
// STRUCTURAL RELATIONSHIPS
// =============================================================

(:Organization)-[:OWNS]->(:Project)
(:Project)-[:HAS_VERSION]->(:ProjectVersion)
(:Package)-[:HAS_RELEASE]->(:Release)

// =============================================================
// DEPENDENCY RELATIONSHIPS (the core graph)
// =============================================================

// Direct dependency from project version to a package release
(:ProjectVersion)-[:DEPENDS_ON {
  scope: "runtime",     // runtime, dev, test, optional, peer
  is_direct: true,
  depth: 0,
  introduced_at: datetime()
}]->(:Release)

// Transitive dependency between package releases
(:Release)-[:DEPENDS_ON {
  scope: "runtime",
  is_direct: false,
  depth: 3
}]->(:Release)

// =============================================================
// LICENSE RELATIONSHIPS
// =============================================================

(:Release)-[:LICENSED_UNDER {
  detection_source: "declared",   // declared, observed, concluded, ai_inferred
  confidence: 0.9812,
  spdx_expression: "MIT",
  file_path: "LICENSE",
  detected_at: datetime()
}]->(:License)

(:License)-[:BELONGS_TO]->(:LicenseFamily)

// License compatibility graph (critical for conflict detection)
(:License)-[:COMPATIBLE_WITH {
  direction: "can_combine",       // can_combine, can_relicense
  conditions: "same_or_later_version",
  source: "SPDX-compatibility-matrix"
}]->(:License)

(:License)-[:INCOMPATIBLE_WITH {
  reason: "GPL-3.0 requires source disclosure; MIT does not impose this on downstream",
  direction: "one_way",           // one_way, mutual
  source: "FSF-compatibility-guide"
}]->(:License)

// =============================================================
// VULNERABILITY RELATIONSHIPS
// =============================================================

(:Release)-[:AFFECTED_BY {
  status: "affected",             // affected, not_affected, fixed
  fixed_in_version: "1.0.1"
}]->(:Vulnerability)

// =============================================================
// POLICY & COMPLIANCE RELATIONSHIPS
// =============================================================

(:Organization)-[:HAS_POLICY]->(:Policy)
(:Policy)-[:HAS_CONDITION]->(:PolicyCondition)

(:ProjectVersion)-[:EVALUATED_AGAINST {
  result: "fail",
  evaluated_at: datetime()
}]->(:Policy)

(:PolicyViolation)-[:VIOLATES]->(:Policy)
(:PolicyViolation)-[:INVOLVES_COMPONENT]->(:Release)
(:PolicyViolation)-[:INVOLVES_LICENSE]->(:License)
(:PolicyViolation)-[:FOUND_IN]->(:ProjectVersion)

// =============================================================
// SCAN RELATIONSHIPS
// =============================================================

(:ScanJob)-[:SCANNED]->(:ProjectVersion)
(:ScanJob)-[:PRODUCED]->(:SBOM)
(:ScanJob)-[:RAISED]->(:PolicyViolation)

// =============================================================
// AI PROVENANCE RELATIONSHIPS
// =============================================================

(:Release)-[:SUSPECTED_DERIVED_FROM {
  file_path: "src/parser.ts",
  similarity_score: 0.94,
  ai_model: "claude-opus-4-6",
  confidence: 0.87,
  detected_at: datetime()
}]->(:Release)
```

### Key Graph Queries

```cypher
// =============================================================
// 1. Find all copyleft licenses in the transitive dependency tree
// =============================================================

MATCH path = (pv:ProjectVersion {version_tag: "v2.4.1"})
  -[:DEPENDS_ON*1..20]->(r:Release)
  -[:LICENSED_UNDER]->(l:License)
  -[:BELONGS_TO]->(f:LicenseFamily {name: "strong-copyleft"})
RETURN r.package_url AS component,
       l.spdx_id AS license,
       length(path) AS depth,
       [n IN nodes(path) WHERE n:Release | n.package_url] AS dependency_chain

// =============================================================
// 2. Find the shortest path through which GPL propagates
// =============================================================

MATCH path = shortestPath(
  (pv:ProjectVersion {version_tag: "v2.4.1"})
  -[:DEPENDS_ON*1..20]->
  (r:Release)-[:LICENSED_UNDER]->(:License {spdx_id: "GPL-3.0-only"})
)
RETURN [n IN nodes(path) WHERE n:Release | n.package_url] AS propagation_path,
       length(path) AS hops

// =============================================================
// 3. Detect license conflicts in the dependency graph
// =============================================================

MATCH (pv:ProjectVersion {version_tag: "v2.4.1"})
  -[:DEPENDS_ON*1..20]->(r1:Release)-[:LICENSED_UNDER]->(l1:License),
  (pv)-[:DEPENDS_ON*1..20]->(r2:Release)-[:LICENSED_UNDER]->(l2:License),
  (l1)-[:INCOMPATIBLE_WITH]->(l2)
WHERE r1 <> r2
RETURN l1.spdx_id AS license_a,
       r1.package_url AS component_a,
       l2.spdx_id AS license_b,
       r2.package_url AS component_b

// =============================================================
// 4. Find the minimal set of dependency swaps to resolve conflicts
// =============================================================

MATCH (pv:ProjectVersion {version_tag: "v2.4.1"})
  -[:DEPENDS_ON*1..20]->(r:Release)-[:LICENSED_UNDER]->(l:License)
  -[:INCOMPATIBLE_WITH]->(:License)<-[:LICENSED_UNDER]-(:Release)
  <-[:DEPENDS_ON*1..20]-(pv)
WITH r, l, count(*) AS conflict_count
ORDER BY conflict_count DESC
MATCH (r)<-[:HAS_RELEASE]-(p:Package)-[:HAS_RELEASE]->(alt:Release)
  -[:LICENSED_UNDER]->(alt_l:License)-[:BELONGS_TO]->(:LicenseFamily {name: "permissive"})
WHERE alt.version > r.version
RETURN r.package_url AS current_component,
       l.spdx_id AS current_license,
       alt.package_url AS suggested_replacement,
       alt_l.spdx_id AS replacement_license,
       conflict_count

// =============================================================
// 5. License drift detection: what changed between two versions?
// =============================================================

MATCH (v1:ProjectVersion {version_tag: "v2.3.0"})
  -[:DEPENDS_ON*1..20]->(r1:Release)-[:LICENSED_UNDER]->(l1:License)
WITH collect({purl: r1.package_url, license: l1.spdx_id}) AS v1_licenses
MATCH (v2:ProjectVersion {version_tag: "v2.4.1"})
  -[:DEPENDS_ON*1..20]->(r2:Release)-[:LICENSED_UNDER]->(l2:License)
WITH v1_licenses, collect({purl: r2.package_url, license: l2.spdx_id}) AS v2_licenses
RETURN [x IN v2_licenses WHERE NOT x IN v1_licenses] AS added_or_changed,
       [x IN v1_licenses WHERE NOT x IN v2_licenses] AS removed_or_changed

// =============================================================
// 6. Impact analysis: what projects are affected by a license change?
// =============================================================

MATCH (l:License {spdx_id: "GPL-3.0-only"})<-[:LICENSED_UNDER]-(r:Release)
  <-[:DEPENDS_ON*1..20]-(pv:ProjectVersion)<-[:HAS_VERSION]-(p:Project)
  <-[:OWNS]-(o:Organization)
RETURN o.name AS organization,
       p.name AS project,
       pv.version_tag AS version,
       r.package_url AS affected_via,
       length(shortestPath((pv)-[:DEPENDS_ON*]->(r))) AS depth
```

---

## Hybrid Architecture: Graph + Relational

In practice, a pure graph database is not ideal for all operations. The recommended architecture pairs a graph database with a relational store:

```
┌──────────────────────────────────────────────────────────────┐
│                    Application Layer                         │
├──────────────────┬──────────────────┬────────────────────────┤
│                  │                  │                        │
│  ┌───────────┐   │  ┌───────────┐   │  ┌──────────────────┐ │
│  │PostgreSQL │   │  │ Neo4j /   │   │  │   Redis          │ │
│  │           │   │  │ PG + AGE  │   │  │                  │ │
│  │ • Users   │   │  │           │   │  │ • Session cache  │ │
│  │ • Orgs    │   │  │ • Deps    │   │  │ • Policy eval    │ │
│  │ • Auth    │   │  │ • License │   │  │   result cache   │ │
│  │ • Scans   │   │  │   compat  │   │  │ • Rate limiting  │ │
│  │ • Audit   │   │  │ • Prop-   │   │  │                  │ │
│  │ • Policies│   │  │   agation │   │  └──────────────────┘ │
│  │ • SBOMs   │   │  │ • Impact  │   │                       │
│  │           │   │  │   analysis│   │                       │
│  └───────────┘   │  └───────────┘   │                       │
│   CRUD / Audit   │  Graph Queries   │                       │
└──────────────────┴──────────────────┴───────────────────────┘
```

- **PostgreSQL**: Handles user management, authentication, organization settings, policy definitions, scan job orchestration, SBOM document storage, and audit logging. These are standard CRUD operations that benefit from relational integrity.
- **Graph Database**: Handles the dependency graph, license compatibility matrix, transitive license propagation analysis, conflict detection, and impact analysis. These are the queries where graph databases excel by orders of magnitude over relational approaches.
- **Synchronization**: When a scan completes and writes results to PostgreSQL, a synchronization process updates the graph database with new dependency edges and license associations. This can be event-driven (scan completion triggers graph update) or batch (periodic full sync).

---

## Pros

- **Natural model for the domain**: Software dependencies are a graph. License propagation through transitive dependencies is a graph traversal problem. Modeling it as a graph eliminates the impedance mismatch of flattening graph structures into relational tables.
- **Transitive dependency analysis**: Queries like "find all paths from my project to a GPL-licensed component" that require recursive CTEs in PostgreSQL (slow, depth-limited) are native O(edges) traversals in a graph database.
- **License compatibility matrix**: Modeling license-to-license compatibility and incompatibility as edges enables queries like "which licenses in my dependency tree are mutually incompatible?" that would require complex self-joins in SQL.
- **Impact analysis**: "If package X changes its license from MIT to GPL, which of our 200 projects are affected?" is a reverse traversal that graph databases answer in milliseconds.
- **Visualization**: The graph model maps directly to visual dependency tree and license conflict diagrams without transformation. Front-end visualization libraries (D3.js, Cytoscape.js) can render the graph query results directly.
- **Aligned with GUAC**: Google's GUAC project has validated the graph approach for software supply chain metadata at scale. The data model aligns with an emerging industry standard.
- **AI-augmented graph reasoning**: LLMs can reason about license conflicts and suggest optimal dependency swaps more effectively when the data is presented as a graph structure rather than flat tables.

## Cons

- **Operational complexity**: Running and maintaining a graph database (Neo4j, Amazon Neptune, or PostgreSQL AGE) alongside PostgreSQL adds infrastructure complexity. The team needs graph database expertise for operations, backup, and monitoring.
- **Data consistency**: Keeping the graph database synchronized with the relational store introduces consistency challenges. During the sync window, the graph may be stale. This is acceptable for analytical queries but not for CI/CD enforcement gates.
- **Limited ecosystem for compliance reporting**: SQL-based reporting tools (Metabase, Superset, Looker) cannot query graph databases directly. Compliance reports for legal teams and regulators must be generated from the relational store or from materialized views.
- **Write performance**: Graph databases are optimized for reads (traversals) but can be slower for bulk writes. SBOM imports with thousands of component nodes and dependency edges require batch ingestion strategies.
- **Cost**: Neo4j Enterprise (required for clustering and advanced features) is commercially licensed. Neo4j Community Edition is free but limited. PostgreSQL AGE is free but less mature than Neo4j for large-scale graph workloads.
- **Query language fragmentation**: Cypher (Neo4j), openCypher, GQL (ISO standard), and Apache AGE's Cypher dialect are similar but not identical. The team must commit to one and accept some lock-in.
- **Overkill for small deployments**: Teams with fewer than 50 projects and shallow dependency trees may not benefit enough from graph queries to justify the additional infrastructure.

---

## Technology Recommendations

| Layer | Technology | Rationale |
|-------|-----------|-----------|
| Graph Database | Neo4j Community/Enterprise or PostgreSQL 16+ with Apache AGE extension | Neo4j is the most mature option; AGE keeps everything in PostgreSQL |
| Relational Database | PostgreSQL 16+ | CRUD operations, audit log, SBOM storage, policy definitions |
| Graph Query Language | Cypher (Neo4j) or openCypher (AGE) | Industry-standard graph query language |
| Synchronization | Apache Kafka or application-level event bus | Event-driven sync from relational writes to graph updates |
| Graph Visualization | Cytoscape.js or D3.js force-directed layouts | Render dependency trees and license conflict graphs |
| API Layer | GraphQL (for frontend queries) + REST (for CI/CD integrations) | GraphQL naturally maps to graph-structured data |
| Caching | Redis | Cache frequently-accessed graph traversal results |

### PostgreSQL AGE as a Single-Database Alternative

For teams that want graph capabilities without running a separate database, PostgreSQL with the Apache AGE extension provides Cypher query support within PostgreSQL:

```sql
-- Create the graph
SELECT * FROM ag_catalog.create_graph('supply_chain');

-- Add nodes
SELECT * FROM cypher('supply_chain', $$
  CREATE (:Package {name: 'express', ecosystem: 'npm', purl: 'pkg:npm/express'})
$$) AS (v agtype);

-- Query transitive copyleft dependencies
SELECT * FROM cypher('supply_chain', $$
  MATCH path = (pv:ProjectVersion {version_tag: 'v2.4.1'})
    -[:DEPENDS_ON*1..20]->(r:Release)
    -[:LICENSED_UNDER]->(l:License {family: 'strong-copyleft'})
  RETURN r.purl, l.spdx_id, length(path) AS depth
$$) AS (component agtype, license agtype, depth agtype);
```

This approach keeps all data in a single PostgreSQL instance, eliminating synchronization complexity while providing graph query capabilities for the dependency and license analysis use cases.

---

## Migration and Scaling Considerations

- **Start with PostgreSQL AGE**: Begin with the single-database approach using Apache AGE. If graph query performance becomes a bottleneck (typically at > 1 million nodes / 10 million edges), migrate the graph to a dedicated Neo4j instance.
- **Graph data ingestion pipeline**: Build an idempotent SBOM-to-graph ingestion pipeline that can process CycloneDX and SPDX documents into graph nodes and edges. Use MERGE (upsert) operations in Cypher to handle re-scans without creating duplicate nodes.
- **License compatibility bootstrap**: Pre-populate the license compatibility graph from the SPDX license list and FSF compatibility guides. This is a one-time data load of approximately 400 licenses and their pairwise compatibility relationships.
- **Graph partitioning**: In Neo4j, use labels and relationship types for logical partitioning. In multi-tenant deployments, add an `org_id` property to all nodes and filter by it in every query (or use Neo4j Fabric for physical multi-tenancy).
- **Backup and disaster recovery**: Graph databases require their own backup strategy. Neo4j supports online backups; PostgreSQL AGE data is backed up with standard pg_dump.
- **Migration from relational (Suggestions 1 or 3)**: Extract the dependency tree and license association data from the relational database and load it into the graph. The relational database continues to serve as the system of record for CRUD operations; the graph is a read-optimized projection (similar to Suggestion 2's read models).
- **Hybrid evolution**: The graph database can serve as one of the read model projections in the event-sourced architecture (Suggestion 2). Events like `DependencyAdded` and `LicenseDetected` trigger graph updates, giving you both the audit trail benefits of event sourcing and the analytical power of graph traversal.
