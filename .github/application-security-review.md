# Application Security Review

**Branch:** `cursor/application-security-review-1c73`  
**Commit:** `295b40119f5e1a1523ca8d4ac46afcf19a535c04`  
**Scanned:** 2026-05-31T18:32:57-07:00 (America/Los_Angeles)

## Findings

### Medium: FGAP bypass on client scope evaluate token endpoints

| Field | Detail |
|-------|--------|
| **Location** | `services/src/main/java/org/keycloak/services/resources/admin/ClientScopeEvaluateResource.java` |
| **Attacker** | Realm admin with FGAP view access to a specific client but without `view-users` / group-scoped user view |
| **Controlled input** | `userId` query parameter on `generate-example-access-token`, `generate-example-id-token`, or `generate-example-userinfo` |
| **Attack path** | Handler calls `auth.clients().requireView(client)` but never `auth.users().requireView(user)`. `getUserModel(userId)` loads any user by UUID and `sessionAware()` mints real token payloads. |
| **Impact** | Disclosure of victim user claims (username, email, roles, attributes) to an admin denied user-view under FGAP. |
| **Remediation** | Call `auth.users().requireView(user)` (or equivalent FGAP check) before loading the user and generating example tokens. |

### Medium: Unrestricted SSRF via identity provider metadata import (`fromUrl`)

| Field | Detail |
|-------|--------|
| **Location** | `services/src/main/java/org/keycloak/services/resources/admin/IdentityProvidersResource.java` |
| **Attacker** | Realm admin with `manage-identity-providers` |
| **Controlled input** | `fromUrl` in JSON body to `POST .../identity-provider/instances/import-config` |
| **Attack path** | `HttpClientProvider.getString(from)` issues server-side GET via `DefaultHttpClientFactory` with no private-IP or metadata URL blocking. |
| **Impact** | SSRF from the Keycloak host to internal services and cloud metadata endpoints. |
| **Remediation** | Enforce URL allowlists, block link-local/private/metadata ranges, or require admins to paste config instead of fetching arbitrary URLs. |
