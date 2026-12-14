# Contributing to `android-vendor-lokmat-c17s`

Project Black Boxx enforces strict legal hygiene, deterministic reproducibility, and hardware-safety standards for the vendor extraction tree.

---

## Mandatory Rules (Non-Negotiable)

> [!CAUTION]
> 1. **Never Commit Proprietary Binaries:** `/proprietary/` and all extracted OEM `.so`, `.bin`, firmware, or APK binaries must **never** be committed to this repository.
> 2. **Never Edit Generated Files by Hand:** `proprietary-files.txt`, `Android.bp`, and `c17s-vendor.mk` are generated deterministically by `extract_blobs.py`. Modify `blob_roots.json` or `exclusions.json` and regenerate via `extract_blobs.py`.
> 3. **No Unverified Electrical, Power, or Thermal Changes:** Do not alter retained thermal, fuel-gauge, or power-table configurations without documented physical bench-test evidence.
> 4. **Document Every Retention & Exclusion:** Every added root in `blob_roots.json` must state its hardware purpose and factory evidence; every removed ODM component must be recorded in `exclusions.json`.
> 5. **No Private Keys:** Never commit signing keys (`*.pem`, `*.key`, `*.pk8`, `*.jks`) into this repository.
