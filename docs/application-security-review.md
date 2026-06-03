# Application Security Review

Commit: `295b40119f5e1a1523ca8d4ac46afcf19a535c04`  
Branch: `cursor/application-security-review-7b43`

## Findings

### 1. [Medium] FGAP bypass on client scope evaluate token endpoints

- **Location:** `services/src/main/java/org/keycloak/services/resources/admin/ClientScopeEvaluateResource.java`
- **Attacker:** Realm admin with client view but not view-users
- **Controlled input:** userId query on example token generators
- **Attack path:** Loads any user and mints token without auth.users().requireView
- **Impact:** User claim disclosure under FGAP
- **Remediation:** Require view-users permission

### 2. [Medium] Unrestricted SSRF via identity provider metadata import fromUrl

- **Location:** `services/src/main/java/org/keycloak/services/resources/admin/IdentityProvidersResource.java`
- **Attacker:** Realm admin with manage-identity-providers
- **Controlled input:** fromUrl in import-config body
- **Attack path:** HttpClientProvider.getString performs server GET without private IP blocking
- **Impact:** SSRF to internal services
- **Remediation:** Block link-local and RFC1918 targets
