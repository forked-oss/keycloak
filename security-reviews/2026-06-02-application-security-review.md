# Application Security Review — keycloak

**Scanned commit:** `295b40119f5e1a1523ca8d4ac46afcf19a535c04`  
**Review date:** 2026-06-02 (scheduled cron)  
**Branch:** `cursor/application-security-review-0a64`

## Summary

This review documents **2** validated finding(s) at medium severity or above.

## 1. [MEDIUM] FGAP bypass on client scope evaluate token endpoints

**Location:** `services/src/main/java/org/keycloak/services/resources/admin/ClientScopeEvaluateResource.java`

**Attacker:** Realm admin with FGAP client view but without view-users

**Controlled input:** userId query parameter on generate-example token endpoints

**Attack path:** Handler requires client view only; getUserModel loads any user and mints real token payloads without auth.users().requireView

**Impact:** Disclosure of victim user claims to admin denied user-view

**Remediation:** Require view-users permission before generating example tokens for a userId

## 2. [MEDIUM] Unrestricted SSRF via identity provider metadata import fromUrl

**Location:** `services/src/main/java/org/keycloak/services/resources/admin/IdentityProvidersResource.java`

**Attacker:** Realm admin with manage-identity-providers

**Controlled input:** fromUrl in POST identity-provider/instances/import-config

**Attack path:** HttpClientProvider.getString performs server-side GET with no private-IP blocking

**Impact:** SSRF from Keycloak host to internal services and metadata

**Remediation:** URL allowlist and block link-local/private addresses
