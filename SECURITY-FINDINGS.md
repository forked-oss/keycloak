# Application Security Findings

Commit scanned: `295b40119f5e1a1523ca8d4ac46afcf19a535c04`

## Active Findings

### 1. OIDC redirect_uri path-traversal bypass for wildcard-registered clients (High)

- **Location:** `services/src/main/java/org/keycloak/protocol/oidc/utils/RedirectUtils.java`
- **Attacker:** Unauthenticated external attacker
- **Controlled input:** `redirect_uri` on `/realms/{realm}/protocol/openid-connect/auth`
- **Attack path:** Victim client registers wildcard redirect such as `https://app.example.com/callback/*`. Attacker supplies `redirect_uri=https://app.example.com/callback/%2E../attacker-capture`. `UNSAFE_PATH_PATTERN` rejects literal `../` and `%2E%2E/` but accepts `%2E../` and double-encoded variants. Keycloak validates and issues redirect with authorization code to attacker-controlled URL.
- **Impact:** Authorization-code and token theft enabling account takeover for clients using path wildcards.
- **Remediation:** Normalize redirect URI paths before wildcard matching; reject encoded dot segments that decode to parent-directory traversal.

### 2. FGAP bypass on organization identity-provider admin endpoints (Medium)

- **Location:** `services/src/main/java/org/keycloak/organization/admin/resource/OrganizationIdentityProvidersResource.java`
- **Attacker:** Authenticated realm admin with organization-scoped FGAP but without realm-level `view-identity-providers` or `manage-identity-providers`
- **Controlled input:** Organization ID and identity-provider alias in admin API paths
- **Attack path:** Org endpoints call only `auth.orgs().requireView/requireManage()` while equivalent realm checks are commented out. Attacker lists and reads identity-provider configuration and manages org-to-IdP associations without realm IdP permissions.
- **Impact:** Cross-permission disclosure of identity-provider endpoints, aliases, and provider settings.
- **Remediation:** Enforce `auth.realm().requireViewIdentityProviders()` / `requireManageIdentityProviders()` on organization IdP endpoints.

### 3. FGAP bypass on client scope evaluate token endpoints (Medium)

- **Location:** `services/src/main/java/org/keycloak/services/resources/admin/ClientScopeEvaluateResource.java`
- **Attacker:** Realm admin with FGAP client view but without view-users permission
- **Controlled input:** `userId` query parameter on generate-example-access-token, generate-example-id-token, or generate-example-userinfo
- **Attack path:** Handler requires client view only; `getUserModel` loads any user by UUID and mints real token payloads without `auth.users().requireView`.
- **Impact:** Disclosure of victim user claims to admin denied user-view under FGAP.

### 4. Unrestricted SSRF via identity provider metadata import fromUrl (Medium)

- **Location:** `services/src/main/java/org/keycloak/services/resources/admin/IdentityProvidersResource.java`
- **Attacker:** Realm admin with manage-identity-providers
- **Controlled input:** `fromUrl` field in POST identity-provider/instances/import-config JSON body
- **Attack path:** `HttpClientProvider.getString` performs server-side GET with no private-IP or metadata URL blocking.
- **Impact:** SSRF from Keycloak host to internal services and cloud metadata.
