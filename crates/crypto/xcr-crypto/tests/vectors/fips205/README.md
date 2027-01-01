<p align="center"><img src="../../../../../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# NIST FIPS 205 Test Vectors (SLH-DSA)

Official NIST Automated Cryptographic Validation Protocol (ACVP) test vectors for SLH-DSA,
used by [`../../fips205_nist_vectors.rs`](../../fips205_nist_vectors.rs) to check
`xcr-crypto`'s from-scratch SLH-DSA implementation (`src/slh_dsa.rs`).

These files are US Government works published by NIST and are in the public domain.

## Source

Downloaded 2026-12-19 from the NIST ACVP-Server repository
(https://github.com/usnistgov/ACVP-Server, `master` branch, directory
`gen-val/json-files/`). The most recent upstream commit touching these vectors was
`c719d09ba78c58c8a2083f0967c23fafb2e088bc` ("RELEASE/v1.1.0.44", 2026-12-01).

Because the upstream `sigGen` (38.2 MB) and `sigVer` (30.8 MB) files exceed 20 MB across all 12
FIPS 205 parameter sets, those two files are filtered to retain only the `testGroups` whose
`parameterSet` is `SLH-DSA-SHAKE-128s` or `SLH-DSA-SHAKE-128f` (all retained groups and test cases
are unmodified; re-serialized with 2-space indentation via `json.dumps(data, indent=2)`).
`keyGen` (75 KB) is kept completely unmodified.

| File | Upstream path | Upstream SHA-256 | Committed SHA-256 |
|---|---|---|---|
| `SLH-DSA-keyGen-FIPS205-internalProjection.json` | `gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json` | `37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592` | `37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592` (unmodified, 75,294 B) |
| `SLH-DSA-sigGen-FIPS205-internalProjection.json` | `gen-val/json-files/SLH-DSA-sigGen-FIPS205/internalProjection.json` | `88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347` | `e5d563cf283ce139f943b3b8addccd9905fc86f4eb5c5f06a6ed0297e93f4111` (filtered, 3,426,987 B) |
| `SLH-DSA-sigVer-FIPS205-internalProjection.json` | `gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json` | `fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0` | `4b06741447521397c68bc0e111bd3922b186d5486cdc4c3e22eab72a4d02dfaf` (filtered, 2,785,132 B) |

The `internalProjection.json` files contain each test's inputs and expected outputs together.

### Reproducing the filter

```bash
python -c '
import json
from pathlib import Path
keep = {"SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f"}
for name in ("sigGen", "sigVer"):
    data = json.loads(Path(f"upstream-{name}.json").read_text(encoding="utf-8"))
    data["testGroups"] = [g for g in data["testGroups"] if g["parameterSet"] in keep]
    Path(f"SLH-DSA-{name}-FIPS205-internalProjection.json").write_text(
        json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
'
```

## What's tested

| File | Cases checked | Cases skipped in file | What it checks |
|---|---|---|---|
| keyGen | 20 (10 per parameter set) | 100 (unsupported parameter sets) | `(skSeed, skPrf, pkSeed)` → exact public and secret key bytes (both internal and 48-byte `keygen_from_seed` APIs) |
| sigGen | 56 (28 per parameter set) | 48 (HashSLH-DSA `preHash`) | Exact signature bytes, deterministic and hedged, through the pure (context string) and internal interfaces; each signature also verifies |
| sigVer | 56 (28 per parameter set; 8 valid, 48 rejected total) | 28 (HashSLH-DSA `preHash`) | Accept valid signatures; reject tampered signatures (`R`, `SIG_FORS`, `SIG_HT`), wrong-length signatures, and modified messages |

The HashSLH-DSA (`preHash`) groups (48 `sigGen` and 28 `sigVer` cases across the two retained
parameter sets) are skipped because Credits doesn't implement pre-hashed signing. Unsupported
parameter sets (SHA2 and 192/256-bit variants: 100 cases in unmodified `keyGen`, plus 520 `sigGen`
and 420 `sigVer` cases excluded during filtering) are also not tested. The test counts and reports
all skipped cases present in the committed files.
