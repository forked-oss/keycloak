# Application Security Review Findings

Commit scanned: `295b40119f5e1a1523ca8d4ac46afcf19a535c04`

## 1. Medium: FGAP bypass on client scope evaluate token endpoints

- Severity: Medium
- Primary location: `services/src/main/java/org/keycloak/services/resources/admin/ClientScopeEvaluateResource.java`
- Attacker: Realm admin with FGAP client view but without `view-users` permission.
- Controlled input: `userId` query parameter on `generate-example-access-token`, `generate-example-id-token`, or `generate-example-userinfo`.
- Attack path: Handler requires client view only; `getUserModel` loads any user by UUID and `sessionAware` mints real token payloads without `auth.users().requireView`.
- Impact: Disclosure of victim user claims to an admin denied user-view under FGAP.
- Remediation: Require `auth.users().requireView` (or equivalent FGAP check) before generating example tokens for a user.

## 2. Medium: Unrestricted SSRF via identity provider metadata import fromUrl

- Severity: Medium
- Primary location: `services/src/main/java/org/keycloak/services/resources/admin/IdentityProvidersResource.java`
- Attacker: Realm admin with `manage-identity-providers`.
- Controlled input: `fromUrl` field in `POST identity-provider/instances/import-config` JSON body.
- Attack path: `HttpClientProvider.getString` performs server-side GET with no private-IP or metadata URL blocking.
- Impact: SSRF from the Keycloak host to internal services and cloud metadata.
- Remediation: Apply SSRF-safe URL validation and block private/link-local destinations for admin metadata import.
