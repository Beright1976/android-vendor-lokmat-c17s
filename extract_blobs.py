#!/usr/bin/env python3
# Project Black Boxx: C17S retained-vendor extraction.
#
# Reads only. Inputs are opened read-only: the pristine factory super.bin, the
# Digital Twin extraction contract and SPDX SBOM, and the AOSP 10 VNDK list.
# Outputs go to the out directory and to proprietary/ in this repository.
#
# Steps:
#   1. Carve the logical "vendor" partition from super.bin using its LP metadata.
#   2. Check the ext4 superblock mount count is 0 (never mounted).
#   3. Derive the retained set from blob_roots.json: roots, DT_NEEDED edges and
#      .so name references, stopping at libraries clean AOSP 10 provides.
#   4. Refuse any path matched by exclusions.json.
#   5. Dump each file with debugfs (read-only) and check its SHA-256 against the
#      contract and the SPDX SBOM.
#   6. Re-parse DT_NEEDED from the extracted bytes and check every dependency
#      resolves inside the retained set, AOSP-generated vendor modules or VNDK 29 / LL-NDK.
#   7. Write proprietary-files.txt, Android.bp, c17s-vendor.mk and the audit bundle.

import argparse, fnmatch, hashlib, json, os, re, shutil, struct, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


# ---------- step 1: LP metadata ----------
def lp_partitions(super_path):
    with open(super_path, "rb") as f:
        f.seek(4096)
        g = f.read(52)
        magic, = struct.unpack_from("<I", g, 0)
        if magic != 0x616C4467:
            sys.exit("super.bin: bad LP geometry magic %#x" % magic)
        f.seek(4096 * 3)
        h = f.read(256)
        magic, major, minor, hdr_size = struct.unpack_from("<IHHI", h, 0)
        if magic != 0x414C5030:
            sys.exit("super.bin: bad LP header magic %#x" % magic)
        tables_size, = struct.unpack_from("<I", h, 44)
        pt = struct.unpack_from("<III", h, 80)
        et = struct.unpack_from("<III", h, 92)
        f.seek(4096 * 3 + hdr_size)
        t = f.read(tables_size)
    parts = {}
    for i in range(pt[1]):
        o = pt[0] + i * pt[2]
        name = t[o:o + 36].rstrip(b"\0").decode()
        _attr, first, num, _grp = struct.unpack_from("<IIII", t, o + 36)
        exts = [struct.unpack_from("<QIQI", t, et[0] + (first + j) * et[2]) for j in range(num)]
        parts[name] = exts
    return parts, (major, minor)


def carve(super_path, name, dest):
    parts, ver = lp_partitions(super_path)
    exts = parts[name]
    h = hashlib.sha256()
    with open(super_path, "rb") as src, open(dest, "wb") as out:
        for num_sectors, target_type, target_data, _src in exts:
            if target_type != 0:
                sys.exit("unsupported LP extent type %d" % target_type)
            src.seek(target_data * 512)
            left = num_sectors * 512
            while left:
                b = src.read(min(left, 1 << 24))
                out.write(b)
                h.update(b)
                left -= len(b)
    with open(dest, "rb") as f:
        f.seek(1024)
        sb = f.read(1024)
    s_magic, = struct.unpack_from("<H", sb, 56)
    s_mnt_count, = struct.unpack_from("<H", sb, 52)
    if s_magic != 0xEF53:
        sys.exit("carved %s is not ext4" % name)
    return {"partition": name, "lp_metadata_version": "%d.%d" % ver, "extents": exts,
            "bytes": os.path.getsize(dest), "sha256": h.hexdigest(), "s_mnt_count": s_mnt_count}


# ---------- ELF ----------
def elf_info(path):
    with open(path, "rb") as f:
        d = f.read()
    if d[:4] != b"\x7fELF":
        return None
    is64 = d[4] == 2
    end = "<" if d[5] == 1 else ">"
    if is64:
        e_phoff, = struct.unpack_from(end + "Q", d, 32)
        e_phentsize, e_phnum = struct.unpack_from(end + "HH", d, 54)
    else:
        e_phoff, = struct.unpack_from(end + "I", d, 28)
        e_phentsize, e_phnum = struct.unpack_from(end + "HH", d, 42)
    loads, dyn = [], None
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        if is64:
            p_type, _fl, p_off, p_vaddr, _pa, p_filesz = struct.unpack_from(end + "IIQQQQ", d, o)
        else:
            p_type, p_off, p_vaddr, _pa, p_filesz = struct.unpack_from(end + "IIIII", d, o)
        if p_type == 1:
            loads.append((p_vaddr, p_off, p_filesz))
        elif p_type == 2:
            dyn = (p_off, p_filesz)
    needed, soname, strtab = [], None, None
    entries = []
    if dyn:
        fmt, sz = (end + "qQ", 16) if is64 else (end + "iI", 8)
        for o in range(dyn[0], dyn[0] + dyn[1], sz):
            tag, val = struct.unpack_from(fmt, d, o)
            if tag == 0:
                break
            entries.append((tag, val))
            if tag == 5:
                strtab = val
    def v2o(v):
        for va, off, fs in loads:
            if va <= v < va + fs:
                return off + (v - va)
        return None
    def cstr(off):
        return d[off:d.index(b"\0", off)].decode()
    if strtab is not None:
        base = v2o(strtab)
        for tag, val in entries:
            if tag == 1:
                needed.append(cstr(base + val))
            elif tag == 14:
                soname = cstr(base + val)
    return {"is64": is64, "needed": needed, "soname": soname, "bytes": d}


# ---------- contract / sbom ----------
def load_contract(path):
    c = json.load(open(path))
    idx = {}
    for f in c["files"]:
        a = f.get("aosp_csv_columns") or {}
        sha = [x["checksumValue"] for x in f["checksums"] if x["algorithm"] == "SHA256"]
        idx[f["fileName"]] = {
            "kind": f["fs_attributes"]["entry_kind"], "link": f["fs_attributes"]["symlink_target"],
            "mode": f["fs_attributes"]["mode_octal"], "ctx": f["fs_attributes"]["selinux_context"],
            "size": f["fs_attributes"]["size_bytes"], "sha": sha[0] if sha else None,
            "gen": bool(a.get("is_platform_generated")), "spdxid": f["SPDXID"]}
    return idx


def load_sbom_sha(path):
    s = json.load(open(path))
    out = {}
    for f in s["files"]:
        # SPDX fileName is relative ("./vendor/..."); the contract uses "/vendor/...".
        name = f["fileName"]
        if name.startswith("./"):
            name = name[1:]
        for x in f.get("checksums", []):
            if x["algorithm"] == "SHA256":
                out.setdefault(name, set()).add(x["checksumValue"])
    return out


def load_vndk(path):
    allowed = set()
    for line in open(path):
        if ":" in line:
            allowed.add(line.split(":", 1)[1].strip())
    return allowed


# ---------- main ----------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--super", required=True)
    ap.add_argument("--contract", required=True)
    ap.add_argument("--spdx", required=True)
    ap.add_argument("--vndk-list", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    roots_cfg = json.load(open(os.path.join(HERE, "blob_roots.json")))
    excl_cfg = json.load(open(os.path.join(HERE, "exclusions.json")))
    work = os.path.join(a.out, "work")
    bundle = os.path.join(a.out, "audit_bundle")
    for d in (work, bundle):
        if os.path.exists(d):
            shutil.rmtree(d)
        os.makedirs(d)

    os.chmod(a.out, 0o755)
    vendor_img = os.path.join(work, "vendor.img")
    carve_rec = carve(a.super, "vendor", vendor_img)
    if carve_rec["s_mnt_count"] != 0:
        sys.exit("vendor s_mnt_count=%d: not pristine" % carve_rec["s_mnt_count"])

    idx = load_contract(a.contract)
    sbom = load_sbom_sha(a.spdx)
    vndk = load_vndk(a.vndk_list)
    gen_names = {os.path.basename(p) for p, r in idx.items() if p.startswith("/vendor/") and r["gen"]}

    dumped = {}
    def dump(path):
        if path in dumped:
            return dumped[path]
        dest = os.path.join(work, "root", path.lstrip("/"))
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        r = subprocess.run(["debugfs", "-R", "dump %s %s" % (path[len("/vendor"):], dest), vendor_img],
                           capture_output=True, text=True)
        if not os.path.isfile(dest):
            sys.exit("debugfs could not dump %s: %s" % (path, r.stderr.strip()))
        dumped[path] = dest
        return dest

    def resolve(path):
        r = idx.get(path)
        seen = 0
        while r and r["kind"] == "symlink" and seen < 8:
            t = r["link"]
            path = t if t.startswith("/") else os.path.normpath(os.path.join(os.path.dirname(path), t))
            r = idx.get(path)
            seen += 1
        return path if r and r["kind"] == "regular_file" else None

    def find_lib(name, is64):
        dirs = ["/vendor/lib64/", "/vendor/lib64/hw/", "/vendor/lib64/egl/"] if is64 else \
               ["/vendor/lib/", "/vendor/lib/hw/", "/vendor/lib/egl/"]
        for d in dirs:
            if d + name in idx:
                return resolve(d + name)
        return None

    # ---- step 3: derive ----
    retained = {}   # path -> list of (group, reason)
    so_re = re.compile(rb"([A-Za-z0-9_.@+\-]+\.so)(?![A-Za-z0-9_.])")
    for g in roots_cfg["groups"]:
        # Breadth-first with sorted references so the output is deterministic.
        stack = [(p, "root") for p in g["roots"]]
        while stack:
            p, why = stack.pop(0)
            p = resolve(p)
            if p is None or any(x[0] == g["id"] for x in retained.get(p, [])):
                continue
            retained.setdefault(p, []).append((g["id"], why))
            info = elf_info(dump(p))
            if not info:
                continue
            refs = [(n, "DT_NEEDED") for n in info["needed"]]
            refs += [(n, "so-reference") for n in sorted({m.decode() for m in so_re.findall(info["bytes"])})
                     if n not in info["needed"]]
            for n, kind in refs:
                q = find_lib(n, info["is64"])
                if q and not idx[q]["gen"]:
                    stack.append((q, "%s of %s" % (kind, os.path.basename(p))))
        data = list(g.get("data", []))
        for gl in g.get("data_globs", []):
            parent = gl.rsplit("/", 1)[0] + "/"
            data += sorted(p for p, r in idx.items() if fnmatch.fnmatchcase(p, gl)
                           and r["kind"] == "regular_file" and "/" not in p[len(parent):])
        for p in data:
            rp = resolve(p)
            if rp is None:
                sys.exit("data path missing from contract: %s" % p)
            retained.setdefault(rp, []).append((g["id"], "factory data"))

    # ---- step 4: exclusions ----
    hits = [(p, e["match"]) for p in retained for e in excl_cfg["excluded"]
            if fnmatch.fnmatchcase(p, e["match"]) or fnmatch.fnmatchcase(os.path.basename(p), e["match"])]
    if hits:
        for p, m in hits:
            print("EXCLUDED PATH IN RETAINED SET: %s (rule %s)" % (p, m), file=sys.stderr)
        sys.exit(1)

    # ---- step 5: dump + hash ----
    rows, sha_fail = [], []
    for p in sorted(retained):
        src = dump(p)
        got = sha256_file(src)
        c_ok = got == idx[p]["sha"]
        s_ok = got in sbom.get(p, set())
        if not (c_ok and s_ok):
            sha_fail.append((p, got, idx[p]["sha"], sorted(sbom.get(p, set()))))
        rows.append((p, got, os.path.getsize(src), idx[p]["mode"], idx[p]["ctx"], retained[p]))
    if sha_fail:
        for f in sha_fail:
            print("SHA MISMATCH", *f, file=sys.stderr)
        sys.exit(1)

    # ---- step 6: ELF closure from extracted bytes ----
    names = {os.path.basename(p) for p in retained}
    elf = {}
    unresolved = []
    for p, *_ in rows:
        info = elf_info(dumped[p])
        if info:
            elf[p] = info
            for n in info["needed"]:
                if n not in names and n not in gen_names and n not in vndk:
                    unresolved.append((p, n))
    neg = []
    for p, *_ in rows:
        with open(dumped[p], "rb") as f:
            b = f.read().lower()
        for word in (b"wiite", b"nrf52", b"weardevice"):
            if word in b:
                neg.append((p, word.decode()))

    # ---- step 7: outputs ----
    prop = os.path.join(HERE, "proprietary")
    if os.path.exists(prop):
        shutil.rmtree(prop)
    for p, *_ in rows:
        dest = os.path.join(prop, p[len("/vendor/"):])
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.copyfile(dumped[p], dest)
        os.chmod(dest, 0o755 if p in elf and "/bin/" in p else 0o644)

    by_group = {}
    for p, sha, size, mode, ctx, why in rows:
        for gid, reason in why:
            by_group.setdefault(gid, []).append((p, sha, reason))
    purpose = {g["id"]: g["purpose"] for g in roots_cfg["groups"]}
    with open(os.path.join(HERE, "proprietary-files.txt"), "w") as f:
        f.write("# Generated by extract_blobs.py from blob_roots.json. Do not edit by hand.\n")
        f.write("# Format: vendor-relative path|sha256 of the pristine factory file  # reason\n")
        f.write("# A file needed by several groups is listed under each.\n")
        for gid in [g["id"] for g in roots_cfg["groups"]]:
            f.write("\n# ---- %s: %s\n" % (gid, purpose[gid]))
            for p, sha, reason in sorted(by_group.get(gid, [])):
                f.write("%s|%s  # %s\n" % (p[len("/vendor/"):], sha, reason))

    write_build_files(rows, elf, names)

    report = {
        "carve": carve_rec, "retained_files": len(rows),
        "retained_elf": len(elf), "retained_data": len(rows) - len(elf),
        "groups": {k: len(v) for k, v in by_group.items()},
        "sha256_contract_and_spdx_mismatches": len(sha_fail),
        "elf_unresolved_dt_needed": unresolved,
        "negative_scan_hits": neg,
        "exclusion_hits": len(hits),
    }
    json.dump(report, open(os.path.join(bundle, "extraction_report.json"), "w"), indent=1, default=list)
    shutil.copyfile(os.path.join(HERE, "proprietary-files.txt"), os.path.join(bundle, "proprietary-files.txt"))
    with open(os.path.join(bundle, "retained_files.tsv"), "w") as f:
        f.write("path\tsha256\tbytes\tmode\tselinux_context\tgroups_and_reasons\n")
        for p, sha, size, mode, ctx, why in rows:
            f.write("%s\t%s\t%d\t%s\t%s\t%s\n" % (p, sha, size, mode, ctx, "; ".join("%s: %s" % w for w in why)))
    os.remove(vendor_img)
    os.chmod(bundle, 0o755)
    for n in os.listdir(bundle):
        os.chmod(os.path.join(bundle, n), 0o644)
    sums = []
    for n in sorted(os.listdir(bundle)):
        sums.append("%s  %s\n" % (sha256_file(os.path.join(bundle, n)), n))
    open(os.path.join(bundle, "SHA256SUMS"), "w").writelines(sums)
    os.chmod(os.path.join(bundle, "SHA256SUMS"), 0o644)
    print(json.dumps({k: (v if not isinstance(v, list) else len(v)) for k, v in report.items() if k != "carve"}, indent=1))
    print("vendor carve sha256", carve_rec["sha256"], "s_mnt_count", carve_rec["s_mnt_count"])
    if unresolved:
        sys.exit(2)


# Retained binaries and libraries whose file name equals an AOSP module name. They get a
# distinct module name and keep their installed file name through "stem".
MODULE_RENAMES = {"wpa_supplicant": "wpa_supplicant_mtk_factory",
                  "libwifi-hal": "libwifi-hal_mtk_factory"}

# Retained libraries installed on the ODM image (/vendor/odm on this device,
# reached as /odm). AOSP 10 always defines the Make module libwifi-hal
# (frameworks/opt/net/wifi/libwifi_hal/Android.mk) with the install path
# vendor/lib64/libwifi-hal.so, so a second module on that path stops kati.
# The vendor linker namespace searches /odm/${LIB} before /vendor/${LIB}
# (system/core/rootdir/etc/ld.config.txt, section [vendor]).
DEVICE_SPECIFIC = {"libwifi-hal_mtk_factory"}


def write_build_files(rows, elf, names):
    libs = {}      # module name -> {"32": path, "64": path, "rel": relpath}
    bins = []
    copies = []
    for p, *_ in rows:
        rel = p[len("/vendor/"):]
        if p in elf and rel.startswith(("lib/", "lib64/")):
            parts = rel.split("/")
            sub = "/".join(parts[1:-1])
            stem = os.path.basename(p)[:-3]
            mod = MODULE_RENAMES.get(stem, stem)
            e = libs.setdefault(mod, {"rel": sub, "stem": stem})
            if e["rel"] != sub:
                sys.exit("library %s installed in two different subdirectories" % mod)
            arch = "64" if parts[0] == "lib64" else "32"
            e[arch] = rel
            e["needed" + arch] = elf[p]["needed"]
        elif p in elf and rel.startswith("bin/"):
            bins.append((rel, elf[p]))
        else:
            copies.append(rel)
    out = ["// Generated by extract_blobs.py. Do not edit by hand.\n",
           "// Retained factory binaries for the C17S. Sources: proprietary/ (extracted, not committed).\n"]
    def shared(needed):
        return sorted(MODULE_RENAMES.get(n[:-3], n[:-3]) for n in needed
                      if n.endswith(".so") and n not in ("libc.so", "libm.so", "libdl.so"))
    for mod in sorted(libs):
        e = libs[mod]
        out.append("\ncc_prebuilt_library_shared {\n    name: \"%s\",\n    owner: \"lokmat\",\n    %s: true,\n    strip: { none: true },\n    check_elf_files: true,\n"
                   % (mod, "device_specific" if mod in DEVICE_SPECIFIC else "vendor"))
        if mod != e["stem"]:
            out.append("    stem: \"%s\",\n" % e["stem"])
        if e["rel"]:
            out.append("    relative_install_path: \"%s\",\n" % e["rel"])
        # srcs and shared_libs are declared per architecture: each comes from
        # the DT_NEEDED of that architecture's own file.
        out.append("    target: {\n")
        for arch, tgt in (("64", "android_arm64"), ("32", "android_arm")):
            if arch in e:
                sl = shared(e["needed" + arch])
                out.append("        %s: {\n            srcs: [\"proprietary/%s\"],\n" % (tgt, e[arch]))
                if sl:
                    out.append("            shared_libs: [%s],\n" % ", ".join('"%s"' % x for x in sl))
                out.append("        },\n")
        out.append("    },\n    compile_multilib: \"%s\",\n}\n" % ("both" if "64" in e and "32" in e else ("64" if "64" in e else "32")))
    for rel, info in sorted(bins):
        stem = os.path.basename(rel)
        mod = MODULE_RENAMES.get(stem, stem)
        sub = "/".join(rel.split("/")[1:-1])
        out.append("\ncc_prebuilt_binary {\n    name: \"%s\",\n    owner: \"lokmat\",\n    vendor: true,\n    strip: { none: true },\n    check_elf_files: true,\n    srcs: [\"proprietary/%s\"],\n" % (mod, rel))
        if mod != stem:
            out.append("    stem: \"%s\",\n" % stem)
        if sub:
            out.append("    relative_install_path: \"%s\",\n" % sub)
        sl = shared(info["needed"])
        if sl:
            out.append("    shared_libs: [%s],\n" % ", ".join('"%s"' % s for s in sl))
        out.append("    compile_multilib: \"%s\",\n}\n" % ("64" if info["is64"] else "32"))
    open(os.path.join(HERE, "Android.bp"), "w").writelines(out)
    mk = ["# Generated by extract_blobs.py. Do not edit by hand.\n\n", "PRODUCT_PACKAGES += \\\n"]
    mods = sorted(libs) + sorted(MODULE_RENAMES.get(os.path.basename(r), os.path.basename(r)) for r, _ in bins)
    mk += ["    %s \\\n" % m for m in mods]
    mk.append("\nPRODUCT_COPY_FILES += \\\n")
    mk += ["    vendor/lokmat/c17s/proprietary/%s:$(TARGET_COPY_OUT_VENDOR)/%s \\\n" % (r, r) for r in sorted(copies)]
    mk.append("\n")
    open(os.path.join(HERE, "c17s-vendor.mk"), "w").writelines(mk)


if __name__ == "__main__":
    main()
