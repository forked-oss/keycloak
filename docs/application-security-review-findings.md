# Application Security Review Findings

**Scanned commit:** `295b40119f5e1a1523ca8d4ac46afcf19a535c04`
**Review date:** 2026-06-01 (scheduled automation)

Validated medium, high, and critical issues with end-to-end attack paths.

## FGAP bypass on client scope evaluate token endpoints

- **Severity:** medium
- **Location:** `services/src/main/java/org/keycloak/services/resources/admin/ClientScopeEvaluateResource.java`
- **Attacker:** Realm admin without view-users
- **Controlled input:** userId query parameter
- **Attack path:** Mints tokens without auth.users().requireView
- **Impact:** User claim disclosure

## Unrestricted SSRF via identity provider metadata import fromUrl

- **Severity:** medium
- **Location:** `services/src/main/java/org/keycloak/services/resources/admin/IdentityProvidersResource.java`
- **Attacker:** Realm admin with manage-identity-providers
- **Controlled input:** fromUrl in import-config
- **Attack path:** HttpClientProvider.getString without IP block
- **Impact:** SSRF from Keycloak host

