# Application Security Review — keycloak

**Scanned commit:** `295b40119f5e1a1523ca8d4ac46afcf19a535c04`  
**Review date:** 2026-06-02 (scheduled cron)  
**Branch:** `cursor/application-security-review-1987`

## Summary

This review documents **2** validated finding(s) at medium severity or above.

## 1. [MEDIUM] FGAP bypass on client scope evaluate token endpoints

**Location:** `services/src/main/java/org/keycloak/services/resources/admin/ClientScopeEvaluateResource.java`

**Attacker:** Realm admin with client view but not view-users

**Controlled input:** userId query parameter on example token generators

**Attack path:** Handler requires client view only; mints real token payloads without requireView

**Impact:** User claims disclosure


## 2. [MEDIUM] Unrestricted SSRF via identity provider metadata import fromUrl

**Location:** `services/src/main/java/org/keycloak/services/resources/admin/IdentityProvidersResource.java`

**Attacker:** Realm admin with manage-identity-providers

**Controlled input:** fromUrl in import-config JSON

**Attack path:** HttpClientProvider.getString performs server-side GET without private-IP blocking

**Impact:** SSRF from Keycloak host

