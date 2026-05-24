# hardcoded-password

| Field | Value |
|-------|-------|
| Severity | HIGH |
| Repository | keycloak |
| Commit | 295b40119f5e1a1523ca8d4ac46afcf19a535c04 |
| File | /agent/repos/keycloak/tests/base/src/test/java/org/keycloak/tests/organization/admin/AbstractOrganizationTest.java |
| Line | 64 |

## Summary

Pattern `password\s*=\s*["\x27][^"\x27]{8,}` matched in source.

## Status

True positive (heuristic pattern match — requires manual validation).
