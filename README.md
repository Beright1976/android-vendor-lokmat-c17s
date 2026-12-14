# Project Black Boxx — Audited Vendor Extraction Tree (`vendor/lokmat/c17s`) (Version 1.0)

**Target Device:** LOKMAT APPLLP 5 MAX (`C17S` / `WP_C17S_PIX_TFT_D4`)  
**Silicon:** MediaTek MT6762V/WB (ARM64 Cortex-A53 octa-core, MT6765 BSP)  
**OS Baseline:** Clean AOSP 10 (API 29 / VNDK 29)  
**Branch:** `c17s-aosp10`  
**Release:** **Version 1.0** — Audited, deterministic, hash-verified proprietary hardware-dependency extraction tree for Project Black Boxx.

---

> [!IMPORTANT]
> **NO PROPRIETARY BINARIES ARE REDISTRIBUTED IN THIS REPOSITORY**
>
> `/proprietary/` is intentionally excluded via `.gitignore`. Device owners extract the irreducible hardware-dependent binaries locally from their own pristine `super.bin` (`s_mnt_count == 0`) using `extract_blobs.py`, which cryptographically verifies every extracted file against the Digital Twin extraction contract and ISO/IEC 5962 SPDX 2.3.1 SBOM.

> [!CAUTION]
> **IMMUTABLE ELECTRICAL, THERMAL & FUEL-GAUGE SAFETY POLICY (LOKMAT APPLLP 5 MAX / C17S)**
>
> Retained fuel-gauge, power-table, and thermal configuration data exist solely to preserve the physical electrical and thermal safety envelope of this wrist-worn device. **No commits or pull requests modifying retained thermal, charging, power-table, or fuel-gauge configurations will be accepted without complete, reproducible physical bench-test evidence.** See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Overview

In **Project Black Boxx**, proprietary components are treated strictly as audited exceptions to the source-built architecture — never as the foundation of the operating system.

Only components with an established hardware purpose are extracted: GPU (PowerVR Rogue GE8320), audio HAL & acoustic tuning XMLs, Bluetooth (`libbt-vendor`, firmware), GNSS (`gps.default`, `mnld`, `mtk_agpsd`), cellular modem/IMS/VoLTE, camera HAL & ISP/3A tuning, fuel-gauge/thermal/power services, and MTK PQ/MMS. Everything replaceable — including Wi-Fi HAL, `wpa_supplicant`, `hostapd`, Keymaster, Gatekeeper, Light HAL, Thermal HAL, `thermald`, and software OMX media codecs — is built from clean AOSP 10 source in the device tree.

### Companion Project Black Boxx Repositories

- **Clean Kernel (Version 1.0):** [`android-kernel-lokmat-mt6765`](https://github.com/Beright1976/android-kernel-lokmat-mt6765) (`c17s-aosp10`)
- **Clean Little Kernel Bootloader (Version 1.0):** [`android-bootable-bootloader-lk-lokmat-c17s`](https://github.com/Beright1976/android-bootable-bootloader-lk-lokmat-c17s) (`c17s-aosp10`)
- **Clean AOSP 10 Device Tree (Version 1.0):** [`android-device-lokmat-c17s`](https://github.com/Beright1976/android-device-lokmat-c17s) (`c17s-aosp10`)
- **Full Device Digital Twin & SPDX SBOM:** [`mt6762-mt6765-Lokmat5Max-FullDeviceDatabase`](https://github.com/Beright1976/mt6762-mt6765-Lokmat5Max-FullDeviceDatabase)

---

## Files

| File | Role |
| --- | --- |
| `blob_roots.json` | Retained hardware groups: purpose, factory evidence, root executables/modules, factory data files, open items |
| `exclusions.json` | Factory components deliberately not carried, with explicit engineering rationale for each |
| `extract_blobs.py` | Read-only deterministic extraction, SHA-256 verification, `DT_NEEDED` closure, and build-file generator |
| `proprietary-files.txt`, `Android.bp`, `c17s-vendor.mk` | Generated deterministically by `extract_blobs.py`; do not edit by hand |
| `proprietary/` | Local extraction output directory (ignored by Git; never committed) |

---

## Extracting Blobs Locally

Requirements: **Python 3** (standard library only) and **`debugfs`** (`e2fsprogs`).

Place this repository at `vendor/lokmat/c17s` inside your AOSP 10 tree and run:

```bash
python3 -I extract_blobs.py \
  --super "$FACTORY_STATE/extracted_partitions/super.bin" \
  --contract "$DIGITAL_TWIN/LOKMAT5MAX_software_digital_twin/output/c17s_extraction_contract.json" \
  --spdx "$DIGITAL_TWIN/LOKMAT5MAX_software_digital_twin/output/c17s_lokmat5max.spdx.json" \
  --vndk-list "$AOSP10/build/make/target/product/gsi/29.txt" \
  --out ../out_vendor_c17s
```

The script fails closed on any SHA-256 mismatch against the contract or SPDX SBOM, any excluded path entering the derived closure, a mounted vendor filesystem (`s_mnt_count != 0`), or any unresolved `DT_NEEDED` dependency.

---

## Deterministic Extraction Method

1. The logical `vendor` partition is carved directly from pristine `super.bin` using its LP metadata.
2. The retained set is computed as the breadth-first closure of the roots in `blob_roots.json` over `DT_NEEDED` and `.so` references, stopping at libraries provided by clean AOSP 10 (VNDK 29 / LL-NDK, or vendor modules marked as AOSP-generated).
3. Each file is dumped via `debugfs` and SHA-256 verified against the contract and SPDX SBOM; `DT_NEEDED` is re-parsed from the extracted bytes.
4. `Android.bp` declares every ELF prebuilt with `check_elf_files: true` and per-architecture `srcs` / `shared_libs` so Soong enforces dependency closure at build time.
5. Breadth-first traversal over sorted references guarantees byte-identical generated manifests across repeated runs.

Non-ELF factory data (including `firmware/rgx.fw`) is installed via `PRODUCT_COPY_FILES` (AOSP 10 `android-security-10.0.0_r75` has no `prebuilt_firmware` module type).

---

## Recorded Discrepancies & Engineering Boundaries

- **Pristine `super.bin` authority:** `extracted_super/vendor.img` (`sha256: 6a932507...`) differs from the vendor bytes carved from `super.bin` (`sha256: e7072364...`) in three 1 MiB blocks at offsets `0x0`, `0x8000000`, and `0x10000000` (ext4 superblock and backup superblock areas; file data is identical). `super.bin` (`s_mnt_count = 0`) is used as the sole extraction authority.
- **`super.bin` LP metadata:** Version `10.0`, `metadata_slot_count = 2`, groups `default` and `main` (`main` maximum `4,292,870,144 B`). Partitions: `product` `1,176,743,936 B`, `system` `1,288,351,744 B`, `vendor` `291,250,176 B`.
- **Wi-Fi & Media replaced from clean source:** Factory Wi-Fi HAL (`libwifi-hal.so`, `android.hardware.wifi@1.0-service-lazy-mediatek`), factory `wpa_supplicant`, `libwapi.so`, and factory `media_profiles_V1_0.xml` are excluded and replaced by clean source-built AOSP 10 equivalents in `device/lokmat/c17s`. No factory file is installed on the ODM image.
- **Static closure completeness boundary:** Static analysis cannot see libraries loaded dynamically by constructed names (such as camera HAL modules); runtime completeness is validated via `/proc/<pid>/maps` captures on hardware.

---

## License

The extraction tooling (`extract_blobs.py`), manifests, exclusion tables, and generated AOSP build definitions in this repository are licensed under the **Apache License 2.0** (see [LICENSE](LICENSE)). No proprietary vendor binaries are distributed in this repository.
