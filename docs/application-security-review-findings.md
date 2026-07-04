# Application Security Review Findings

Repository: [keycloak](https://github.com/forked-oss/keycloak)

Total active findings: 19

## FGAP bypass on client scope evaluate token endpoints

**Severity:** medium

**Location:** services/src/main/java/org/keycloak/services/resources/admin/ClientScopeEvaluateResource.java

**Attacker:** Realm admin with FGAP client view but without view-users permission

**Controlled input:** userId query parameter on generate-example-access-token, generate-example-id-token, or generate-example-userinfo

**Attack path:** Handler requires client view only; getUserModel loads any user by UUID and sessionAware mints real token payloads without auth.users().requireView

**Impact:** Disclosure of victim user claims to admin denied user-view under FGAP

## Unrestricted SSRF via identity provider metadata import fromUrl

**Severity:** medium

**Location:** services/src/main/java/org/keycloak/services/resources/admin/IdentityProvidersResource.java

**Attacker:** Realm admin with manage-identity-providers

**Controlled input:** fromUrl field in POST identity-provider/instances/import-config JSON body

**Attack path:** HttpClientProvider.getString performs server-side GET with no private-IP or metadata URL blocking

**Impact:** SSRF from Keycloak host to internal services and cloud metadata

## OIDC redirect_uri path-traversal bypass for wildcard-registered clients

**Severity:** high

**Location:** services/src/main/java/org/keycloak/protocol/oidc/utils/RedirectUtils.java

**Attacker:** Unauthenticated external attacker

**Controlled input:** redirect_uri on /realms/{realm}/protocol/openid-connect/auth with encoded parent-directory segments such as %2E../

**Attack path:** Wildcard prefix matches but UNSAFE_PATH_PATTERN rejects literal ../ and %2E%2E/ while accepting %2E../ and double-encoded variants; authorization code issued to attacker-controlled URL

**Impact:** Authorization-code and token theft enabling account takeover for clients using path wildcards

## FGAP bypass on organization identity-provider admin endpoints

**Severity:** medium

**Location:** services/src/main/java/org/keycloak/organization/admin/resource/OrganizationIdentityProvidersResource.java

**Attacker:** Authenticated realm admin with organization-scoped FGAP but without realm-level view-identity-providers or manage-identity-providers

**Controlled input:** Organization ID and identity-provider alias in admin API paths

**Attack path:** Org endpoints call only auth.orgs().requireView/requireManage while equivalent realm IdP permission checks are commented out

**Impact:** Cross-permission disclosure and management of identity-provider configuration without realm IdP admin rights

## FGAP bypass organization invitation secrets exposed to view-only org admins

**Severity:** high

**Location:** services/src/main/java/org/keycloak/organization/admin/resource/OrganizationInvitationResource.java

**Attacker:** Realm admin with FGAP view but not manage permission on target organization

**Controlled input:** GET organization invitations list or single invitation by ID

**Attack path:** Parent router enforces requireView only; getInvitations and getInvitation have no requireManage; toRepresentation returns full inviteLink with signed token

**Impact:** Account pre-emption and organization membership hijack for pending invitations

## FGAP bypass enumerate realm/client roles via client evaluate-scopes not-granted endpoint

**Severity:** medium

**Location:** services/src/main/java/org/keycloak/services/resources/admin/ClientScopeEvaluateScopeMappingsResource.java

**Attacker:** Realm admin with FGAP client-view on one client without role-view permissions

**Controlled input:** GET evaluate-scopes/scope-mappings/{roleContainerId}/not-granted with realm name or another client UUID

**Attack path:** Parent checks requireView(client) only; getNotGrantedScopeMappings streams all roles in target container without auth.roles().canView filter

**Impact:** Cross-permission role metadata disclosure under fine-grained admin permissions

## Open redirect after organization invite acceptance via unvalidated redirectUri

**Severity:** medium

**Location:** services/src/main/java/org/keycloak/authentication/actiontoken/inviteorg/InviteOrgActionTokenHandler.java

**Attacker:** Organization admin who can set Organization.redirectUrl and send invitations

**Controlled input:** Organization redirectUrl embedded into signed InviteOrgActionToken at invite creation

**Attack path:** handleToken redirects to token.getRedirectUri() with Response.FOUND without RedirectUtils.verifyRedirectUri unlike other action token handlers

**Impact:** Phishing and credential theft leveraging trusted Keycloak domain after invite completion

## LDAP search base injection via admin user query LDAP_ENTRY_DN attribute

**Severity:** medium

**Location:** federation/ldap/src/main/java/org/keycloak/storage/ldap/LDAPStorageProvider.java

**Attacker:** Realm admin with query-users permission including FGAP-scoped query admins

**Controlled input:** Admin Users API q=LDAP_ENTRY_DN:{arbitrary_dn}

**Attack path:** searchLDAPByAttributes sets ldapQuery.setSearchDn from attacker value overriding configured usersDn with no subtree validation

**Impact:** Unauthorized LDAP object enumeration using Keycloak LDAP service account credentials

## FGAP bypass organization invite endpoints act on users without user permission checks

**Severity:** medium

**Location:** services/src/main/java/org/keycloak/organization/admin/resource/OrganizationInvitationResource.java

**Attacker:** Realm admin with FGAP manage on a specific organization only without user view or manage permissions

**Controlled input:** id form param on invite-existing-user or email on invite-user

**Attack path:** inviteExistingUser and inviteUser require only auth.orgs().requireManage while addMember in same resource requires auth.users().requireManage; org admin can invite arbitrary realm users and trigger invitation emails

**Impact:** User existence confirmation, harassment via org-branded invites, and membership pre-emption outside FGAP user scope

## FGAP bypass on brute-force user admin UI endpoint

**Severity:** high

**Location:** rest/admin-ui-ext/src/main/java/org/keycloak/admin/ui/rest/BruteForceUsersResource.java

**Attacker:** Realm admin with FGAP query-users permission but without view-users on target users

**Controlled input:** Search parameters on GET brute-force users admin UI endpoint

**Attack path:** toRepresentation applies usersEvaluator.canView filter only when AdminPermissionsSchema is disabled; with FGAP enabled the stream returns all matching users including brute-force metadata without per-user view checks

**Impact:** Cross-permission disclosure of user representations and brute-force lockout status for users outside FGAP view scope

## FGAP bypass on organization member listing

**Severity:** medium

**Location:** services/src/main/java/org/keycloak/organization/admin/resource/OrganizationMemberResource.java

**Attacker:** Realm admin with user view permission but without organization-scoped FGAP view on all returned organizations

**Controlled input:** member-id path parameter on GET .../members/{member-id}/organizations

**Attack path:** getOrganizations requires auth.users().requireView(member) then streams provider.getByMember without auth.orgs().requireView or canView per returned organization

**Impact:** Disclosure of organization membership and metadata for organizations outside the caller's FGAP organization scope

## SSRF via OIDC sector_identifier_uri fetch during client configuration

**Severity:** medium

**Location:** services/src/main/java/org/keycloak/protocol/oidc/utils/PairwiseSubMapperValidator.java

**Attacker:** Realm admin with manage-clients or ability to set client sector_identifier_uri

**Controlled input:** sector_identifier_uri in OIDC client or protocol mapper configuration pointing to internal URLs

**Attack path:** validateSectorIdentifierUri calls HttpClientProvider.getString on the configured URI with no private-IP or metadata URL blocking to load redirect URI JSON

**Impact:** SSRF from Keycloak host to internal services and cloud metadata during client validation

## FGAP bypass enumerate users via role member listing

**Severity:** high

**Location:** services/src/main/java/org/keycloak/services/resources/admin/RoleContainerResource.java

**Attacker:** Realm admin with FGAP scoped view on a role container and query-users but without view on users outside FGAP scope

**Controlled input:** role-name and pagination on GET roles/{role-name}/users

**Attack path:** getUsersInRole requires auth.roles().requireView and auth.users().requireQuery but streams all role members without auth.users().canView filter unlike UsersResource.toRepresentation

**Impact:** Cross-scope disclosure of usernames emails and full UserRepresentation for users outside FGAP view boundary

## FGAP bypass enumerate users via group member listing

**Severity:** high

**Location:** services/src/main/java/org/keycloak/services/resources/admin/GroupResource.java

**Attacker:** FGAP-scoped admin with view-members on a group but without per-user view outside FGAP scope

**Controlled input:** group-id and pagination on GET groups/{group-id}/members

**Attack path:** getMembers requires auth.groups().requireViewMembers only; returns all group members without auth.users().canView filter

**Impact:** Enumeration and PII disclosure for users outside admin FGAP user-view boundary via standard groups API

## FGAP bypass probe user admin permissions via policy evaluation

**Severity:** medium

**Location:** services/src/main/java/org/keycloak/authorization/admin/PolicyEvaluationService.java

**Attacker:** Admin with view-authorization on FGAP admin-permissions client without view on target users

**Controlled input:** userId on POST policy/evaluate

**Attack path:** evaluate requires requireViewAuthorization only; createIdentity loads arbitrary user by ID copies role mappings and returns FGAP policy evaluation without auth.users().requireView

**Impact:** Reconnaissance of FGAP-effective admin permissions and role assignments for users outside caller view scope

## FGAP bypass enumerate groups via role group listing

**Severity:** medium

**Location:** services/src/main/java/org/keycloak/services/resources/admin/RoleContainerResource.java

**Attacker:** FGAP-scoped admin with view on a role but limited group visibility

**Controlled input:** role-name and pagination on GET roles/{role-name}/groups

**Attack path:** getGroupsInRole requires auth.roles().requireView only; streams all groups holding role without auth.groups().canView filter unlike GroupsResource

**Impact:** Disclosure of group names hierarchy and attributes outside admin FGAP group-view scope

## Unauthenticated SSRF via X509 CRL Distribution Point during client-certificate login

**Severity:** high

**Location:** services/src/main/java/org/keycloak/authentication/authenticators/x509/CertificateValidator.java

**Attacker:** Unauthenticated user on realm with X509 client-certificate auth and CRLDP checking enabled

**Controlled input:** CRL Distribution Point URLs embedded in presented client certificate

**Attack path:** checkRevocationStatus fetches CDP URLs from attacker certificate via CRLFileLoader before validateTrust completes

**Impact:** SSRF from Keycloak host to internal HTTP LDAP endpoints and cloud metadata without admin privileges

## Unauthenticated SSRF via X509 OCSP Authority Information Access during client-certificate login

**Severity:** high

**Location:** services/src/main/java/org/keycloak/authentication/authenticators/x509/CertificateValidator.java

**Attacker:** Unauthenticated user on realm with X509 auth and OCSP checking enabled without fixed responder URI

**Controlled input:** OCSP responder URL in certificate Authority Information Access extension

**Attack path:** checkRevocationUsingOCSP issues outbound OCSP request to certificate AIA URL before trust validation

**Impact:** Blind SSRF probing of internal HTTP services from Keycloak process

## SSRF via SAML SP metadata descriptor URL on client key load

**Severity:** medium

**Location:** services/src/main/java/org/keycloak/protocol/saml/SamlMetadataPublicKeyLoader.java

**Attacker:** Realm admin or FGAP admin with manage permission on a SAML client

**Controlled input:** saml.metadataDescriptorUrl client attribute with internal URL

**Attack path:** SamlProtocolUtils.createKeyLocatorForClient calls HttpClientProvider.getString on configured metadata URL with no SSRF filtering during SAML operations

**Impact:** SSRF from Keycloak host to internal services during SAML SP key loading distinct from IdP import-config path
