# Application Security Review — keycloak

**Scan date:** 2026-06-02 (Pacific)
**Commit:** `295b40119f5e1a1523ca8d4ac46afcf19a535c04`
**Branch:** `cursor/application-security-review-126f`

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer tracking; follow each project's security disclosure process before public discussion.

## 1. [MEDIUM] FGAP bypass on client scope evaluate token endpoints

- **Location:** `services/src/main/java/org/keycloak/services/resources/admin/ClientScopeEvaluateResource.java`
- **Impact:** Disclosure of victim user claims to admin denied user-view under FGAP

## 2. [MEDIUM] Unrestricted SSRF via identity provider metadata import fromUrl

- **Location:** `services/src/main/java/org/keycloak/services/resources/admin/IdentityProvidersResource.java`
- **Impact:** SSRF from Keycloak host to internal services and cloud metadata

## Remediation priorities

Address high-severity items first. Each finding should be verified on the scanned commit before patch design.
