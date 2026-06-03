# Application Security Review Findings

**Repository:** keycloak
**Commit:** `295b40119f5e1a1523ca8d4ac46afcf19a535c04`
**Branch:** `cursor/application-security-review-df00`
**Scan date:** 2026-06-03 (scheduled review)

Validated medium-or-higher findings with end-to-end attack paths.

## 1. [Medium] FGAP bypass on client scope evaluate token endpoints

- **Location:** `services/src/main/java/org/keycloak/services/resources/admin/ClientScopeEvaluateResource.java`
- **Attacker:** Realm admin with FGAP client view but without view-users permission
- **Controlled input:** `userId` query parameter on generate-example-access-token, generate-example-id-token, or generate-example-userinfo
- **Attack path:** Handler requires client view only; `getUserModel` loads any user by UUID and mints real token payloads without `auth.users().requireView`.
- **Impact:** Disclosure of victim user claims to admin denied user-view under FGAP.
- **Remediation:** Require `auth.users().requireView(user)` before generating example tokens.

## 2. [Medium] Unrestricted SSRF via identity provider metadata import fromUrl

- **Location:** `services/src/main/java/org/keycloak/services/resources/admin/IdentityProvidersResource.java`
- **Attacker:** Realm admin with manage-identity-providers
- **Controlled input:** `fromUrl` field in POST `identity-provider/instances/import-config` JSON body
- **Attack path:** `HttpClientProvider.getString` performs server-side GET with no private-IP or metadata URL blocking.
- **Impact:** SSRF from Keycloak host to internal services and cloud metadata.
- **Remediation:** Block private/link-local destinations for admin metadata import URLs.
