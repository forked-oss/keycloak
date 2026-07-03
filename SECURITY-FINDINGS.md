# Application Security Review — Keycloak

**Scan commit:** `295b40119f5e1a1523ca8d4ac46afcf19a535c04`  
**Review date:** 2026-07-02 (PST)

## New in this review

### [HIGH] Unauthenticated SSRF via X509 CRL Distribution Point during client-certificate login

- **Location:** `services/src/main/java/org/keycloak/authentication/authenticators/x509/CertificateValidator.java`
- **Attacker:** Unauthenticated user on realm with X509 auth + CRLDP enabled
- **Input:** CRL Distribution Point URLs in presented client certificate
- **Path:** `checkRevocationStatus` → `CRLFileLoader` fetches CDP URLs before `validateTrust`
- **Impact:** SSRF to internal HTTP/LDAP endpoints and cloud metadata
- **Remediation:** Validate trust before outbound fetches; block private/metadata URLs

### [HIGH] Unauthenticated SSRF via X509 OCSP AIA during client-certificate login

- **Location:** `services/src/main/java/org/keycloak/authentication/authenticators/x509/CertificateValidator.java`
- **Attacker:** Unauthenticated user on realm with OCSP enabled and no fixed responder URI
- **Input:** OCSP URL in certificate AIA extension
- **Path:** `checkRevocationUsingOCSP` contacts certificate AIA before trust validation
- **Impact:** Blind SSRF from Keycloak host
- **Remediation:** Same as CRLDP — reorder checks and apply SSRF filtering

### [MEDIUM] SSRF via SAML SP metadata descriptor URL on client key load

- **Location:** `services/src/main/java/org/keycloak/protocol/saml/SamlMetadataPublicKeyLoader.java`
- **Attacker:** Realm admin or FGAP client manager
- **Input:** `saml.metadataDescriptorUrl` on SAML client
- **Path:** `SamlProtocolUtils.createKeyLocatorForClient` → `HttpClientProvider.getString` without SSRF filter
- **Impact:** SSRF during SAML SP key loading (distinct from IdP import-config)
- **Remediation:** Apply same URL allowlist/blocklist as IdP metadata import

## Previously reported (active)

| Severity | Location | Title |
|----------|----------|-------|
| medium | services/.../ClientScopeEvaluateResource.java | FGAP bypass on evaluate token endpoints |
| medium | services/.../IdentityProvidersResource.java | SSRF via IdP metadata import fromUrl |
| high | services/.../RedirectUtils.java | OIDC redirect_uri path-traversal bypass |
| medium | services/.../OrganizationIdentityProvidersResource.java | FGAP bypass on org IdP endpoints |
| high | services/.../OrganizationInvitationResource.java | FGAP bypass org invitation secrets |
| medium | services/.../ClientScopeEvaluateScopeMappingsResource.java | FGAP bypass evaluate-scopes not-granted |
| medium | services/.../InviteOrgActionTokenHandler.java | Open redirect after org invite |
| medium | federation/ldap/.../LDAPStorageProvider.java | LDAP search base injection |
| medium | services/.../OrganizationInvitationResource.java | FGAP bypass org invite user actions |
| high | rest/admin-ui-ext/.../BruteForceUsersResource.java | FGAP bypass brute-force users UI |
| medium | services/.../OrganizationMemberResource.java | FGAP bypass org member listing |
| medium | services/.../PairwiseSubMapperValidator.java | SSRF via sector_identifier_uri |
| high | services/.../RoleContainerResource.java | FGAP bypass role member listing |
| high | services/.../GroupResource.java | FGAP bypass group member listing |
| medium | services/.../PolicyEvaluationService.java | FGAP bypass policy evaluation probe |
| medium | services/.../RoleContainerResource.java | FGAP bypass role group listing |
