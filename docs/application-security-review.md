# Application Security Review — keycloak

**Scanned commit:** `295b40119f5e1a1523ca8d4ac46afcf19a535c04`
**Review date:** 2026-06-19 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer triage; follow each project's security disclosure process before public discussion.

## 1. [HIGH] OIDC redirect_uri path-traversal bypass for wildcard-registered clients

- **Location:** `services/src/main/java/org/keycloak/protocol/oidc/utils/RedirectUtils.java`
- **Attacker:** Unauthenticated external attacker
- **Controlled input:** redirect_uri on /realms/{realm}/protocol/openid-connect/auth with encoded parent-directory segments such as %2E../
- **Attack path:** Wildcard prefix matches but UNSAFE_PATH_PATTERN rejects literal ../ and %2E%2E/ while accepting %2E../ and double-encoded variants; authorization code issued to attacker-controlled URL
- **Impact:** Authorization-code and token theft enabling account takeover for clients using path wildcards

## 2. [HIGH] FGAP bypass organization invitation secrets exposed to view-only org admins

- **Location:** `services/src/main/java/org/keycloak/organization/admin/resource/OrganizationInvitationResource.java`
- **Attacker:** Realm admin with FGAP view but not manage permission on target organization
- **Controlled input:** GET organization invitations list or single invitation by ID
- **Attack path:** Parent router enforces requireView only; getInvitations and getInvitation have no requireManage; toRepresentation returns full inviteLink with signed token
- **Impact:** Account pre-emption and organization membership hijack for pending invitations

## 3. [MEDIUM] FGAP bypass on client scope evaluate token endpoints

- **Location:** `services/src/main/java/org/keycloak/services/resources/admin/ClientScopeEvaluateResource.java`
- **Attacker:** Realm admin with FGAP client view but without view-users permission
- **Controlled input:** userId query parameter on generate-example-access-token, generate-example-id-token, or generate-example-userinfo
- **Attack path:** Handler requires client view only; getUserModel loads any user by UUID and sessionAware mints real token payloads without auth.users().requireView
- **Impact:** Disclosure of victim user claims to admin denied user-view under FGAP

## 4. [MEDIUM] Unrestricted SSRF via identity provider metadata import fromUrl

- **Location:** `services/src/main/java/org/keycloak/services/resources/admin/IdentityProvidersResource.java`
- **Attacker:** Realm admin with manage-identity-providers
- **Controlled input:** fromUrl field in POST identity-provider/instances/import-config JSON body
- **Attack path:** HttpClientProvider.getString performs server-side GET with no private-IP or metadata URL blocking
- **Impact:** SSRF from Keycloak host to internal services and cloud metadata

## 5. [MEDIUM] FGAP bypass on organization identity-provider admin endpoints

- **Location:** `services/src/main/java/org/keycloak/organization/admin/resource/OrganizationIdentityProvidersResource.java`
- **Attacker:** Authenticated realm admin with organization-scoped FGAP but without realm-level view-identity-providers or manage-identity-providers
- **Controlled input:** Organization ID and identity-provider alias in admin API paths
- **Attack path:** Org endpoints call only auth.orgs().requireView/requireManage while equivalent realm IdP permission checks are commented out
- **Impact:** Cross-permission disclosure and management of identity-provider configuration without realm IdP admin rights

## 6. [MEDIUM] FGAP bypass enumerate realm/client roles via client evaluate-scopes not-granted endpoint

- **Location:** `services/src/main/java/org/keycloak/services/resources/admin/ClientScopeEvaluateScopeMappingsResource.java`
- **Attacker:** Realm admin with FGAP client-view on one client without role-view permissions
- **Controlled input:** GET evaluate-scopes/scope-mappings/{roleContainerId}/not-granted with realm name or another client UUID
- **Attack path:** Parent checks requireView(client) only; getNotGrantedScopeMappings streams all roles in target container without auth.roles().canView filter
- **Impact:** Cross-permission role metadata disclosure under fine-grained admin permissions

## 7. [MEDIUM] Open redirect after organization invite acceptance via unvalidated redirectUri

- **Location:** `services/src/main/java/org/keycloak/authentication/actiontoken/inviteorg/InviteOrgActionTokenHandler.java`
- **Attacker:** Organization admin who can set Organization.redirectUrl and send invitations
- **Controlled input:** Organization redirectUrl embedded into signed InviteOrgActionToken at invite creation
- **Attack path:** handleToken redirects to token.getRedirectUri() with Response.FOUND without RedirectUtils.verifyRedirectUri unlike other action token handlers
- **Impact:** Phishing and credential theft leveraging trusted Keycloak domain after invite completion

## 8. [MEDIUM] LDAP search base injection via admin user query LDAP_ENTRY_DN attribute

- **Location:** `federation/ldap/src/main/java/org/keycloak/storage/ldap/LDAPStorageProvider.java`
- **Attacker:** Realm admin with query-users permission including FGAP-scoped query admins
- **Controlled input:** Admin Users API q=LDAP_ENTRY_DN:{arbitrary_dn}
- **Attack path:** searchLDAPByAttributes sets ldapQuery.setSearchDn from attacker value overriding configured usersDn with no subtree validation
- **Impact:** Unauthorized LDAP object enumeration using Keycloak LDAP service account credentials

## 9. [MEDIUM] FGAP bypass organization invite endpoints act on users without user permission checks

- **Location:** `services/src/main/java/org/keycloak/organization/admin/resource/OrganizationInvitationResource.java`
- **Attacker:** Realm admin with FGAP manage on a specific organization only without user view or manage permissions
- **Controlled input:** id form param on invite-existing-user or email on invite-user
- **Attack path:** inviteExistingUser and inviteUser require only auth.orgs().requireManage while addMember in same resource requires auth.users().requireManage; org admin can invite arbitrary realm users and trigger invitation emails
- **Impact:** User existence confirmation, harassment via org-branded invites, and membership pre-emption outside FGAP user scope
