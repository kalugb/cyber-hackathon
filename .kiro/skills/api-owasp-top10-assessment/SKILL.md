---
name: api-owasp-top10-assessment
description: 'Orchestrator for an end-to-end OWASP API Security Top 10 (2023) assessment.
  Rather than re-inlining detailed checklists, this skill dispatches each API risk to
  the focused security skill that owns that technique (BOLA/IDOR, JWT/authentication,
  rate limiting, SSRF, CORS/headers, sensitive data exposure, NoSQL injection, attack-surface
  discovery). Use as the entry point to plan and sequence an API security engagement.'
domain: cybersecurity
subdomain: api-security
tags:
- penetration-testing
- api-security
- owasp
- rest-api
- authentication
- jwt
- bola
- idor
- authorization
- orchestrator
version: 1.0.0
author: mahipal
license: Apache-2.0
nist_csf:
- PR.PS-01
- ID.RA-01
- PR.DS-10
- DE.CM-01
---

# OWASP API Security Top 10 Assessment (Orchestrator)

This skill plans and sequences a complete OWASP API Security Top 10 (2023)
assessment. It does **not** re-implement detailed attack checklists; instead it
dispatches each risk category to the dedicated skill that owns the technique,
so there is a single source of truth for every test.

## When to Use

- Authorized API penetration testing engagements.
- Assessing REST APIs (incl. this project's FastAPI backend) before release.
- Reviewing API security posture against the OWASP API Security Top 10 (2023).
- Sequencing a multi-risk engagement that touches authorization, authentication,
  rate limiting, SSRF, injection, and misconfiguration.

## Prerequisites

- **Authorization**: written scope covering all endpoints to be tested.
- API documentation: OpenAPI/Swagger spec, Postman collection, or route map.
- Tooling: Burp Suite/OWASP ZAP proxy, Postman/Newman, ffuf, curl/httpie, jq.

## Workflow

Run the phases in order. Each phase maps to a focused skill that carries the
actual tests; invoke it directly and follow its workflow.
### Phase 0 — Discover and Map the API Surface
Dispatch to **`attack-surface-discovery-and-enumeration`**: endpoint inventory,
VCS/Git or API-route mapping, shadow/api version discovery.
Local helper: `scripts/testing-api-security-with-owasp-top-10__agent.py`.

### Phase 1 — API1 Broken Object Level Authorization (BOLA) + API5 Function-Level Auth
Dispatch to **`broken-access-control-and-idor-testing`**: forced browsing,
IDOR via identifier manipulation, cross-user object access, and function/role
escalation.
Local helpers: `scripts/testing-api-for-broken-object-level-authorization__agent.py`,
references `testing-api-for-broken-object-level-authorization__api-reference.md`.

### Phase 2 — API2 Broken Authentication
Dispatch to **`jwt-security-testing`** (token forgery/tampering, alg confusion,
`none`, weak secrets) and **`api-rate-limiting-and-abuse-prevention`** (brute
force, credential stuffing, token lifecycle).
Local helper: `scripts/testing-api-authentication-weaknesses__agent.py`.

### Phase 3 — API3 Broken Object Property Level Authorization (mass assignment / data exposure)
Dispatch to **`broken-access-control-and-idor-testing`** (property-level/mass
assignment) and **`sensitive-data-exposure-testing`** (excessive data in
responses, PII/credential leakage).
Local helpers: `scripts/testing-api-for-mass-assignment-vulnerability__agent.py`,
`scripts/exploiting-mass-assignment-in-rest-apis__agent.py`,
`scripts/exploiting-excessive-data-exposure-in-api__agent.py`.

### Phase 4 — API4 Resource Consumption + API6 Unrestricted Sensitive Flows
Dispatch to **`api-rate-limiting-and-abuse-prevention`**: throttling checks,
trivial-bypass techniques, abuse-pattern detection, OTP/SMS/email flooding.

### Phase 5 — API7 Server-Side Request Forgery
Dispatch to **`ssrf-exploitation`**: direct SSRF to internal services/cloud
metadata, blind SSRF via out-of-band detection.
### Phase 6 — API8 Security Misconfiguration
Dispatch to **`header-injection-and-cors-testing`** (CORS, Host/header trust,
email header injection) and **`security-headers-and-hardening`** (security
headers, WAF/RASP posture).

### Phase 7 — API9 Improper Inventory Management
Dispatch to **`attack-surface-discovery-and-enumeration`**: deprecated/unmanaged
endpoints, undocumented API versions, shadow swagger/docs.

### Phase 8 — API10 Unsafe Consumption of APIs
Route through the injection skills that match the stack in scope
(e.g. **`nosql-injection-testing`** for MongoDB-backed APIs, **`api-fuzzing-and-testing-tools`**
for malformed/edge-case input on third-party/webhook data). Verify the app does
not blindly trust callback/upstream payloads.
Local helper: `scripts/exploiting-api-injection-vulnerabilities__agent.py`.
## Key Concepts

| OWASP API | Risk | Primary skill to invoke |
|-----------|------|--------------------------|
| API1 | Broken Object Level Authorization (BOLA) | broken-access-control-and-idor-testing |
| API2 | Broken Authentication | jwt-security-testing, api-rate-limiting-and-abuse-prevention |
| API3 | Broken Object Property Level Auth | broken-access-control-and-idor-testing, sensitive-data-exposure-testing |
| API4 | Resource Consumption | api-rate-limiting-and-abuse-prevention |
| API5 | Broken Function Level Auth | broken-access-control-and-idor-testing |
| API6 | Unrestricted Sensitive Flows | api-rate-limiting-and-abuse-prevention |
| API7 | SSRF | ssrf-exploitation |
| API8 | Security Misconfiguration | header-injection-and-cors-testing, security-headers-and-hardening |
| API9 | Improper Inventory Mgmt | attack-surface-discovery-and-enumeration |
| API10 | Unsafe API Consumption | nosql-injection-testing, api-fuzzing-and-testing-tools |

## Output Format

Produce an assessment report per risk found:

- **Title** (e.g. "BOLA on orders API").
- **Severity** (Critical / High / Medium / Low).
- **Endpoint(s)** and the exact request/response used to demonstrate.
- **Impact** on confidentiality/integrity/availability.
- **Remediation** (targeted to the stack, e.g. FastAPI dependency checks /
  object ownership validation for MongoDB).

## Supporting Assets

`assets/`, `references/`, and `scripts/` retain the detailed checklists and
automation agents from the skills this orchestrator supersedes. Keep them for
standalone use, but prefer invoking the dedicated skills above for authoritative
how-to detail.