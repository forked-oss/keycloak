# Application Security Review — keycloak

**Scanned commit:** `295b40119f5e1a1523ca8d4ac46afcf19a535c04`
**Review date:** 2026-06-02

## Summary

**2** validated finding(s) at medium severity or above.

### 1. [MEDIUM] FGAP bypass on client scope evaluate token endpoints

**Location:** `services/src/main/java/org/keycloak/services/resources/admin/ClientScopeEvaluateResource.java`

**Attacker:** Realm admin with FGAP client view but without view-users permission

**Controlled input:** userId query parameter on generate-example-access-token, generate-example-id-token, or generate-example-userinfo

**Attack path:** Handler requires client view only; getUserModel loads any user by UUID and sessionAware mints real token payloads without auth.users().requireView

**Impact:** Disclosure of victim user claims to admin denied user-view under FGAP

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.

### 2. [MEDIUM] Unrestricted SSRF via identity provider metadata import fromUrl

**Location:** `services/src/main/java/org/keycloak/services/resources/admin/IdentityProvidersResource.java`

**Attacker:** Realm admin with manage-identity-providers

**Controlled input:** fromUrl field in POST identity-provider/instances/import-config JSON body

**Attack path:** HttpClientProvider.getString performs server-side GET with no private-IP or metadata URL blocking

**Impact:** SSRF from Keycloak host to internal services and cloud metadata

**Remediation:** Apply input validation and authorization at the trust boundary; use parameterized APIs and post-resolution permission checks where applicable.
