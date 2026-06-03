# Application Security Review

Repository: **keycloak**
Scanned commit: `295b40119f5e1a1523ca8d4ac46afcf19a535c04`
Branch: `cursor/application-security-review-6a2c`

Validated medium-or-higher findings with end-to-end attack paths.

## 1. [MEDIUM] FGAP bypass on client scope evaluate token endpoints

- **Location:** `services/src/main/java/org/keycloak/services/resources/admin/ClientScopeEvaluateResource.java`
- **Attacker:** Realm admin with FGAP client view but without view-users permission
- **Controlled input:** userId query parameter on generate-example-access-token endpoints
- **Attack path:** Handler requires client view only; getUserModel loads any user by UUID without auth.users().requireView
- **Impact:** Disclosure of victim user claims to admin denied user-view under FGAP
- **Remediation:** Enforce auth.users().requireView(user) before generating example tokens.

## 2. [MEDIUM] Unrestricted SSRF via identity provider metadata import fromUrl

- **Location:** `services/src/main/java/org/keycloak/services/resources/admin/IdentityProvidersResource.java`
- **Attacker:** Realm admin with manage-identity-providers
- **Controlled input:** fromUrl in POST identity-provider/instances/import-config
- **Attack path:** HttpClientProvider.getString performs server-side GET with no private-IP blocking
- **Impact:** SSRF from Keycloak host to internal services and cloud metadata
- **Remediation:** Apply SSRF URL validation on admin HTTP fetches.
