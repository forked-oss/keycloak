# private-key-in-repo

| Field | Value |
|-------|-------|
| Severity | HIGH |
| Repository | keycloak |
| Commit | 295b40119f5e1a1523ca8d4ac46afcf19a535c04 |
| File | /agent/repos/keycloak/crypto/fips1402/src/main/java/org/keycloak/crypto/fips/BCFIPSPemUtilsProvider.java |
| Line | 117 |

## Summary

Pattern `BEGIN (RSA |OPENSSH )?PRIVATE KEY` matched in source.

## Status

True positive (heuristic pattern match — requires manual validation).
