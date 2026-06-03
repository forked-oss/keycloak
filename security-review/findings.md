# Application Security Review — Keycloak

**Commit:** `295b40119f5e1a1523ca8d4ac46afcf19a535c04`  
**Branch:** `cursor/application-security-review-1c80`  
**Scanned:** 2026-06-02

## Findings

### 1. [MEDIUM] FGAP bypass on client scope evaluate token endpoints

| Field | Detail |
|-------|--------|
| **Location** | `services/src/main/java/org/keycloak/services/resources/admin/ClientScopeEvaluateResource.java` |
| **Attacker** | Realm admin with FGAP client view but without view-users permission |
| **Controlled input** | `userId` query parameter on `generate-example-access-token`, `generate-example-id-token`, or `generate-example-userinfo` |
| **Attack path** | Handler requires client view only; `getUserModel` loads any user by UUID and mints real token payloads without `auth.users().requireView` |
| **Impact** | Disclosure of victim user claims to admin denied user-view under FGAP |

### 2. [MEDIUM] Unrestricted SSRF via identity provider metadata import `fromUrl`

| Field | Detail |
|-------|--------|
| **Location** | `services/src/main/java/org/keycloak/services/resources/admin/IdentityProvidersResource.java` |
| **Attacker** | Realm admin with `manage-identity-providers` |
| **Controlled input** | `fromUrl` field in `POST identity-provider/instances/import-config` JSON body |
| **Attack path** | `HttpClientProvider.getString` performs server-side GET with no private-IP or metadata URL blocking; parsed config returned to caller |
| **Impact** | SSRF from Keycloak host to internal services and cloud metadata with response disclosure |

### 3. [MEDIUM] FGAP bypass on evaluate-scopes `scope-mappings` enables role enumeration

| Field | Detail |
|-------|--------|
| **Location** | `services/src/main/java/org/keycloak/services/resources/admin/ClientScopeEvaluateScopeMappingsResource.java` |
| **Attacker** | FGAP delegate with view on one client only (no realm role view, no view on other clients) |
| **Controlled input** | `roleContainerId` path parameter on `GET .../evaluate-scopes/scope-mappings/{roleContainerId}/not-granted` or `/granted` |
| **Attack path** | Parent checks `auth.clients().requireView(client)` only; `/not-granted` streams all roles from `roleContainer` without `auth.roles()::canView`; `/granted` skips `canView` when evaluated client has `fullScopeAllowed` |
| **Impact** | Enumeration of realm or other-client roles despite FGAP restrictions on role visibility |
