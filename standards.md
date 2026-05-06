# Standards & API Reference

> Project: License Compliance Manager · Generated: 2026-05-03

## Industry Standards & Specifications

### ISO Standards

**ISO/IEC 5962:2021 — SPDX® Specification V2.2.1**
- URL: https://www.iso.org/standard/81870.html
- The international standard for Software Package Data Exchange (SPDX), defining a structured data format for communicating software component metadata, licensing, and supply chain information. SPDX 3.0 (published April 2024) is the current version; the ISO standard currently covers v2.2.1. Any license compliance tool generating SBOMs should support SPDX as a primary output format.

**ISO/IEC 5230:2020 — OpenChain Specification (License Compliance)**
- URL: https://www.iso.org/standard/81039.html
- Specifies the key requirements for a quality open source license compliance program. Based on the Linux Foundation OpenChain Specification 2.1, it defines 13 core requirements that a compliance program must satisfy. A license compliance manager should be able to help organisations achieve and demonstrate conformance with this standard.

**ISO/IEC 19770-2:2015 — Software Identification (SWID) Tags**
- URL: https://www.iso.org/standard/65666.html
- Defines a structured XML metadata format for uniquely identifying installed software products. SWID tags support automated software inventory, patch management, and policy compliance checks. The NTIA accepts SWID as one of three valid SBOM formats alongside SPDX and CycloneDX, making support for this standard relevant to federal supply chain contexts.

### W3C & IETF Standards

**IETF CoSWID — Concise Software Identification Tags (RFC draft)**
- URL: https://www.ietf.org/archive/id/draft-ietf-sacm-coswid-15.html
- A concise (binary) encoding of SWID tags using CBOR, intended for constrained devices and IoT contexts. Relevant for compliance tools targeting embedded or resource-limited environments where full XML-based SWID tags are impractical.

### Data Model & API Specifications

**CycloneDX Bill of Materials Standard (ECMA-424)**
- URL: https://cyclonedx.org/specification/overview/ · GitHub: https://github.com/CycloneDX/specification
- The OWASP-originated, ECMA International–published full-stack BOM standard (v1.7 released October 2025). Supports SBOM, SaaSBOM, HBOM, AI/ML-BOM, CBOM, and VEX formats in JSON, XML, and Protocol Buffers. Optimised for DevSecOps vulnerability tracking alongside license metadata. Any modern license compliance tool should support CycloneDX as a first-class output format.

**SPDX Specification (SPDX 3.0)**
- URL: https://spdx.dev/ · License list: https://spdx.org/licenses/
- The Linux Foundation's SBOM standard (ISO/IEC 5962). Provides SPDX short identifiers as machine-readable license references, expressed in JSON, YAML, RDF/XML, tag-value, and spreadsheet formats. The SPDX License List is the canonical reference for license identifiers used across the entire compliance ecosystem.

**REUSE Specification v3.3 (FSFE)**
- URL: https://reuse.software/spec-3.3/
- A practical specification from the Free Software Foundation Europe for declaring copyright and licensing information at the individual file level using SPDX tags. Version 3.3 released November 2024 with REUSE.toml support. Widely adopted by corporate and institutional projects (DLR, KDE, Software Heritage). A license compliance tool should be able to lint repositories for REUSE compliance.

**OSI Approved Licenses API**
- URL: https://opensource.org/licenses · API announcement: https://opensource.org/blog/introducing-the-new-api-for-osi-approved-licenses
- The Open Source Initiative provides a public, free REST API serving the canonical list of OSI-approved licenses with SPDX identifiers cross-walked into the data. This enables compliance tools to determine at query-time whether a given SPDX licence identifier is OSI-approved, without maintaining a local copy of the list.

**deps.dev (Open Source Insights) API — Google**
- URL: https://deps.dev/ · Docs: https://docs.deps.dev/ · GitHub: https://github.com/google/deps.dev
- Google's public API providing free access to security metadata (dependencies, licenses, advisories, health signals) for over 50 million open source package versions across Cargo, Maven, npm, NuGet, PyPI, and RubyGems. Available as JSON over HTTP and gRPC. Invaluable as a data source for enriching license detection with ground-truth package-level license metadata.

**ClearlyDefined API**
- URL: https://clearlydefined.io/ · Docs: https://docs.clearlydefined.io/
- An OSI-stewarded crowdsourced database of license metadata for open source components, powering GitHub's licensing data (40 million+ components). Offers a REST API for querying and contributing curated license definitions. Launched v2.0 in 2024 with LicenseRef support and GUAC integration. A license compliance tool could leverage ClearlyDefined as a fallback data source for components not in its own database.

### Security & Authentication Standards

**NIST SP 800-218 — Secure Software Development Framework (SSDF) v1.1**
- URL: https://csrc.nist.gov/pubs/sp/800/218/final · CISA page: https://www.cisa.gov/resources-tools/resources/nist-sp-800-218-secure-software-development-framework-v11-recommendations-mitigating-risk-software
- Prescribes secure software development practices across four groups (PO, PS, PW, RV). Requires organisations to understand the provenance of third-party components, including via SBOM, and to continuously monitor for vulnerabilities. A license compliance tool helps satisfy the supply-chain provenance requirements of the SSDF. NIST released SP 800-218A in July 2024 (GenAI extension) and SP 800-218r1 (v1.2 draft) in December 2025.

**NTIA Minimum Elements for a Software Bill of Materials**
- URL: https://www.ntia.gov/report/2021/minimum-elements-software-bill-materials-sbom · 2025 CISA update: https://public-inspection.federalregister.gov/2025-16147.pdf
- Defines the minimum data fields, automation support, and practices required for a valid SBOM under Executive Order 14028. Required for software sold to the US federal government. Accepted formats are SPDX, CycloneDX, and SWID. CISA issued updated minimum elements in 2025 reflecting improved tooling maturity. License compliance tools must produce SBOMs meeting these requirements to serve US government customers.

**OAuth 2.0 (RFC 6749) / API Key Authentication**
- URL: https://datatracker.ietf.org/doc/html/rfc6749
- The de facto standard for authorising third-party integrations. Most license compliance SaaS products (FOSSA, Snyk, Sonatype) use API key authentication for CI/CD integrations and OAuth 2.0 for user-facing SSO. A license compliance tool should support both patterns.

### MCP Server Specifications

The Model Context Protocol (MCP) is not yet widely adopted in the license compliance tooling space. However, an AI-native license compliance manager could expose an MCP server interface to allow LLM agents to query license status, policy violations, and SBOM data programmatically. The MCP specification is at https://modelcontextprotocol.io/. This represents an open architectural opportunity not yet addressed by incumbent tools.

---

## Similar Products — Developer Documentation & APIs

### FOSSA

- **Description:** Commercial SaaS platform for automated open source license compliance and SBOM generation. Covers 17+ languages with 99.8% claimed accuracy against a proprietary license database.
- **API Documentation:** https://docs.fossa.com/docs/api
- **API Reference (Enterprise):** https://docs.fossa.com/reference/enterprise-api
- **SDKs/Libraries:** CLI (fossa-cli) via Docker (`fossa/fossa-cli`); GitHub Actions integration (`fossas/fossa-action`); Python client (`fossas/PyFOSSAKit`)
- **Developer Guide:** https://docs.fossa.com/docs/api-reference
- **Standards:** REST/JSON; SPDX and CycloneDX SBOM output; NTIA-compliant SBOMs
- **Authentication:** API key (push-only or full-access tokens); OAuth 2.0 for SSO

### Black Duck (Synopsys)

- **Description:** Enterprise SCA platform surfacing declared, sublicensed, and binary-embedded licences with custom policy management and the BDSA vulnerability advisory dataset.
- **API Documentation:** https://documentation.blackduck.com/bundle/bd-hub/page/SDK/API_List1.html
- **OpenAPI Spec:** Available at `https://<server>/api-doc/openapi3-public.json` on self-hosted instances
- **SDKs/Libraries:** Python (`blackducksoftware/hub-rest-api-python` on PyPI and GitHub); .NET community client
- **Developer Guide:** https://documentation.blackduck.com · Training: https://synopsys.skilljar.com/black-duck-hub-using-the-api
- **Standards:** REST/JSON; OpenAPI 3; SPDX and CycloneDX SBOM output; Postman collection available
- **Authentication:** API key / bearer token; LDAP/SSO for user authentication

### Snyk Open Source

- **Description:** Developer-first SCA tool combining license compliance with vulnerability scanning, tightly integrated into developer workflows via CLI, IDE plugins, and PR checks.
- **API Documentation:** https://docs.snyk.io/snyk-api
- **REST API:** https://docs.snyk.io/snyk-api/rest-api
- **License Endpoints (v1):** https://docs.snyk.io/snyk-api/reference/licenses-v1
- **SDKs/Libraries:** Official CLI (`snyk/cli`); Terraform provider; multiple community SDKs
- **Developer Guide:** https://docs.snyk.io/snyk-api/rest-api/about-the-rest-api
- **Standards:** REST/JSON; OpenAPI 3.0.3; JSON:API; SPDX and CycloneDX SBOM output
- **Authentication:** API key; OAuth 2.0 for enterprise SSO

### Sonatype Nexus Lifecycle (IQ Server)

- **Description:** Enterprise SCA with policy enforcement gates in CI/CD, supporting SPDX and CycloneDX SBOM output and deep integration with build tools (Maven, Gradle, npm, etc.).
- **API Documentation:** https://help.sonatype.com/en/iq-api-reference.html
- **REST API Guide:** https://help.sonatype.com/en/rest-apis.html
- **License Legal API:** https://help.sonatype.com/iqserver/automating/rest-apis/license-legal-rest-api---v2
- **SDKs/Libraries:** In-product Swagger UI for exploration; curl-based examples in docs; community Java and Python clients
- **Developer Guide:** https://books.sonatype.com/sonatype-clm-book/
- **Standards:** REST/JSON; OpenAPI 3 (Swagger); SPDX and CycloneDX SBOM output
- **Authentication:** User token pairs (userCode + passcode); basic auth for initial token creation

### SCANOSS

- **Description:** Open-source SBOM and licence scanning engine using snippet-matching across 200+ million indexed URLs. Offers both a free OSS tier and commercial cloud plans.
- **API Documentation:** https://scanoss.readthedocs.io/en/latest/
- **GitHub Organisation:** https://github.com/scanoss
- **SDKs/Libraries:** Python (`scanoss-py`); JavaScript/Node; SBOM Workbench (GUI); CLI; IDE integrations
- **Developer Guide:** https://scanoss.readthedocs.io/projects/scanoss-py/en/latest/
- **Standards:** REST/JSON; OpenAPI; SPDX and CycloneDX SBOM output; snippet-level scanning
- **Authentication:** API key for cloud tier; self-hosted open source requires no authentication

### FOSSology

- **Description:** Linux Foundation–hosted open-source license scanning and compliance workflow system. Provides CLI, web UI, and a REST API for programmatic integration.
- **API Documentation:** https://github.com/fossology/fossology/wiki/FOSSology-REST-API
- **OpenAPI Spec:** https://github.com/fossology/fossology/blob/master/src/www/ui/api/documentation/openapi.yaml
- **SDKs/Libraries:** .NET client (`fossology/FOSSology.REST.dotnet`, available on NuGet); community Python wrappers
- **Developer Guide:** https://github.com/fossology/fossology
- **Standards:** REST/JSON; OpenAPI; SPDX and CycloneDX SBOM output
- **Authentication:** User session tokens via REST login endpoint; no OAuth 2.0 in core

### ClearlyDefined

- **Description:** OSI-stewarded crowdsourced platform for curating and sharing open source license metadata. Powers GitHub's license display and integrates with ORT and GUAC.
- **API Documentation:** https://docs.clearlydefined.io/
- **GitHub:** https://github.com/clearlydefined/service
- **SDKs/Libraries:** REST API consumed directly; ORT integration; cdsbom CLI for SBOM enhancement
- **Developer Guide:** https://docs.clearlydefined.io/
- **Standards:** REST/JSON; SPDX identifiers; ClearlyDefined coordinate scheme for package identification
- **Authentication:** GitHub OAuth for curations/contributions; public read access is unauthenticated

### deps.dev (Open Source Insights) — Google

- **Description:** Google's public service providing dependency graphs, license data, vulnerability information, and health signals for 50 million+ open source package versions.
- **API Documentation:** https://docs.deps.dev/
- **GitHub:** https://github.com/google/deps.dev
- **SDKs/Libraries:** JSON/HTTP REST API; gRPC API; BigQuery public dataset
- **Developer Guide:** https://docs.deps.dev/faq/
- **Standards:** REST/JSON; gRPC/Protocol Buffers; SPDX license identifiers in responses
- **Authentication:** No authentication required; public and free

---

## Notes

- **SBOM format convergence:** SPDX and CycloneDX are effectively co-equal standards. SPDX is the ISO standard and preferred for licence-focused use cases; CycloneDX (ECMA-424) is preferred for security-focused DevSecOps workflows. A production-grade tool must support both.
- **Regulatory tailwinds:** EO 14028 and the NTIA minimum elements mandate SBOMs for US federal software procurement. The EU Cyber Resilience Act (CRA, in force 2024, compliance deadline 2027) imposes similar SBOM and vulnerability disclosure obligations for software sold in the EU. These regulatory drivers significantly expand the addressable market for license compliance tooling.
- **Emerging area — AI/ML BOM:** CycloneDX 1.6+ introduced ML-BOM for AI model components. As AI-generated code and AI model dependencies become common in software products, license compliance tools will need to handle AI model licences alongside traditional OSS licences.
- **Data freshness gap:** Neither deps.dev nor ClearlyDefined covers all package ecosystems uniformly. An AI-native tool that can actively identify and fill data gaps (e.g., via LLM-assisted licence text parsing) would address a real pain point in existing tooling.
