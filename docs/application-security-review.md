# Application Security Review — keycloak

**Scanned commit:** `295b40119f5e1a1523ca8d4ac46afcf19a535c04`
**Review date:** 2026-06-11 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.

## [MEDIUM] FGAP bypass on client scope evaluate token endpoints

- **Location:** `services/src/main/java/org/keycloak/services/resources/admin/ClientScopeEvaluateResource.java`
- **Attacker:** Realm admin with client view only
- **Controlled input:** userId on generate-example-token endpoints
- **Attack path:** Loads any user and mints tokens without view-users check
- **Impact:** User claim disclosure

## [MEDIUM] Unrestricted SSRF via IdP metadata import fromUrl

- **Location:** `services/src/main/java/org/keycloak/services/resources/admin/IdentityProvidersResource.java`
- **Attacker:** Realm admin with manage-identity-providers
- **Controlled input:** fromUrl in import-config body
- **Attack path:** HttpClientProvider.getString with no private IP blocking
- **Impact:** SSRF to internal services
