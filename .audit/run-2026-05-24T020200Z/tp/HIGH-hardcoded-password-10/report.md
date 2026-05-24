# hardcoded-password

| Field | Value |
|-------|-------|
| Severity | HIGH |
| Repository | keycloak |
| Commit | 295b40119f5e1a1523ca8d4ac46afcf19a535c04 |
| File | /agent/repos/keycloak/test-framework/ui/src/main/java/org/keycloak/testframework/ui/page/SelectAuthenticatorPage.java |
| Line | 19 |

## Summary

Pattern `password\s*=\s*["\x27][^"\x27]{8,}` matched in source.

## Status

True positive (heuristic pattern match — requires manual validation).
