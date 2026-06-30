# Security Review — 2026-06-30

Commit scanned: `295b40119f5e1a1523ca8d4ac46afcf19a535c04`

**Findings:** 16 (no new findings in this scan)

## Known findings

- **High:** FGAP bypass enumerate users via group member listing
- **High:** FGAP bypass enumerate users via role member listing
- **High:** FGAP bypass on brute-force user admin UI endpoint
- **High:** FGAP bypass organization invitation secrets exposed to view-only org admins
- **High:** OIDC redirect_uri path-traversal bypass for wildcard-registered clients
- **Medium:** FGAP bypass enumerate groups via role group listing
- **Medium:** FGAP bypass enumerate realm/client roles via client evaluate-scopes not-granted endpoint
- **Medium:** FGAP bypass on client scope evaluate token endpoints
- **Medium:** FGAP bypass on organization identity-provider admin endpoints
- **Medium:** FGAP bypass on organization member listing
- **Medium:** FGAP bypass organization invite endpoints act on users without user permission checks
- **Medium:** FGAP bypass probe user admin permissions via policy evaluation
- **Medium:** LDAP search base injection via admin user query LDAP_ENTRY_DN attribute
- **Medium:** Open redirect after organization invite acceptance via unvalidated redirectUri
- **Medium:** SSRF via OIDC sector_identifier_uri fetch during client configuration
- **Medium:** Unrestricted SSRF via identity provider metadata import fromUrl
