# SLH-DSA test vectors

Source: National Institute of Standards and Technology, ACVP-Server,
commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`.

https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files

`acvp.json` contains selected cases from the `internalProjection.json` files in
`SLH-DSA-keyGen-FIPS205`, `SLH-DSA-sigGen-FIPS205`, and
`SLH-DSA-sigVer-FIPS205`. Modified on 2026-12-08 by selecting one key-generation
case per parameter set, one internal signing case per parameter set and
randomization mode, and positive and negative internal and external pure
verification cases per parameter set. Group parameters are copied into each case.
All twelve FIPS 205 parameter sets are covered. External verification cases
exercise context framing. HashSLH-DSA (prehash mode) is not implemented.

See COPYRIGHT for the unmodified NIST notice.
