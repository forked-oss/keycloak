# Application Security Review

**Branch:** `cursor/application-security-review-8f44`  
**Commit:** `295b40119f5e1a1523ca8d4ac46afcf19a535c04`  
**Reviewed:** 2026-06-01

## Findings

### [MEDIUM] FGAP bypass on client scope evaluate token endpoints

| Field | Detail |
|-------|--------|
| **Location** | `services/src/main/java/org/keycloak/services/resources/admin/ClientScopeEvaluateResource.java` |
| **Attacker** | Realm admin with FGAP client view but without view-users permission |
| **Controlled input** | `userId` query parameter on generate-example-access-token, generate-example-id-token, or generate-example-userinfo |
| **Attack path** | Handler requires client view only; `getUserModel` loads any user by UUID and mints real token payloads without `auth.users().requireView`. |
| **Impact** | Disclosure of victim user claims to admins denied user-view under FGAP. |
| **Remediation** | Require `view-users` permission before loading user models for token generation. |

### [MEDIUM] Unrestricted SSRF via identity provider metadata import fromUrl

| Field | Detail |
|-------|--------|
| **Location** | `services/src/main/java/org/keycloak/services/resources/admin/IdentityProvidersResource.java` |
| **Attacker** | Realm admin with manage-identity-providers |
| **Controlled input** | `fromUrl` field in POST identity-provider/instances/import-config JSON body |
| **Attack path** | `HttpClientProvider.getString` performs server-side GET with no private-IP or metadata URL blocking. |
| **Impact** | SSRF from Keycloak host to internal services and cloud metadata. |
| **Remediation** | Block private IP ranges, link-local addresses, and cloud metadata endpoints for admin-initiated fetches. |
