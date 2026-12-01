#!/usr/bin/env python3
"""Opt-in targeted profiles for CVE-2025-8177 and CVE-2026-9605.

This does NOT touch the legacy run_analysis.sh pipeline.  It writes only under
targeted_results/ and runs the target binaries directly with ASAN.

Usage:
  python3 targeted_profiles.py --profile 8177 --workers 3
  python3 targeted_profiles.py --profile 9605 --workers 3
"""
import argparse, concurrent.futures as cf, os, random, re, shutil, struct, subprocess, sys, time
from pathlib import Path

BASE = Path(__file__).resolve().parent
OUT = BASE / "targeted_results"
TMP = Path("/tmp/opencode/targeted_profiles")
TMP.mkdir(parents=True, exist_ok=True)

TIFF_VERSIONS = ["3.9.3", "3.9.4", "3.9.5", "3.9.6", "4.0.10", "4.1.0"]
DWG_VERSIONS = ["0.12.4", "0.12.5", "0.13", "0.13.3"]

def tiff_bin(ver): return BASE / "tiff-versions" / f"tiff-{ver}" / "tools" / "thumbnail"
def dwg_bin(ver): return BASE / "libredwg-versions" / f"libredwg-{ver}" / "programs" / "dwgbmp"

def run(binp, args, timeout=6):
    env = dict(os.environ)
    env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1:symbolize=1:allocator_may_return_null=1"
    try:
        p = subprocess.run([str(binp)] + [str(a) for a in args],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout, env=env)
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return 124, "", "TIMEOUT"
    except Exception as e:
        return 1, "", f"RUNERR {e}"

def is_target_crash(stderr, fn, required_kind=None):
    if "AddressSanitizer" not in stderr:
        return False, ""
    kind = ""
    for line in stderr.splitlines():
        if "ERROR: AddressSanitizer" in line:
            m = re.search(r"AddressSanitizer: ([^\n]+)", line)
            kind = m.group(1).strip() if m else "unknown"
            break
    if required_kind and required_kind not in kind:
        return False, kind
    # require the target function to appear in a stack frame
    for line in stderr.splitlines():
        if re.match(r"\s*#\d+", line) and fn in line:
            return True, kind
    return False, kind

# ---------------- TIFF IFD helper ----------------
def tiff_ifd_entries(data):
    if data[:2] == b"II": e = "<"
    elif data[:2] == b"MM": e = ">"
    else: return None
    off = struct.unpack(e + "I", data[4:8])[0]
    if off + 2 > len(data): return None
    n = struct.unpack(e + "H", data[off:off+2])[0]
    ents = []
    for i in range(n):
        p = off + 2 + 12*i
        if p + 12 > len(data): break
        tag, typ, cnt, val = struct.unpack(e + "HHII", data[p:p+12])
        sz = {1:1,2:1,3:2,4:4,5:8}.get(typ, 0)
        inline = sz*cnt <= 4
        if inline:
            raw = data[p+8:p+12][:sz*cnt]
            if typ == 3 and cnt == 1: value = struct.unpack(e+"H", raw[:2])[0]
            elif typ == 4 and cnt == 1: value = struct.unpack(e+"I", raw[:4])[0]
            elif typ == 1 and cnt == 1: value = raw[0]
            else: value = None
        else:
            value = None
        ents.append((tag, typ, cnt, val, p, sz, inline, value))
    return e, off, n, ents

def patch_tiff_tag(data, tag, value):
    data = bytearray(data)
    parsed = tiff_ifd_entries(data)
    if not parsed: return None
    e, off, n, ents = parsed
    for (t, typ, cnt, val, p, sz, inline, cur) in ents:
        if t != tag or not inline or sz*cnt > 4: continue
        if typ == 3:
            data[p+8:p+10] = struct.pack(e+"H", value & 0xffff)
        elif typ == 4:
            data[p+8:p+12] = struct.pack(e+"I", value & 0xffffffff)
        elif typ == 1:
            data[p+8] = value & 0xff
        else:
            return None
        return bytes(data)
    return None

def gen_valid_tiffs(seed_dir):
    seed_dir.mkdir(parents=True, exist_ok=True)
    try:
        from PIL import Image
        import numpy as np
    except Exception:
        return []
    out = []
    dims = [(4128,32),(32,16416),(216,274),(512,512),(1024,64),(64,1024),(4096,32),(32,4096)]
    for w,h in dims:
        arr = np.zeros((h,w), dtype=np.uint8)
        arr[::2,::2] = 1
        im = Image.fromarray(arr*255, mode="L").convert("1")
        p = seed_dir / f"valid_{w}x{h}.tif"
        try:
            im.save(p, compression="group4")
            out.append(p)
        except Exception:
            pass
    return out

def profile_8177(workers, max_candidates):
    outdir = OUT / "8177"; outdir.mkdir(parents=True, exist_ok=True)
    seeds = []
    ref = BASE / "in/libtiff/CVE-2025-8177.tif"
    if ref.exists(): seeds.append(ref)
    seeds += gen_valid_tiffs(outdir / "seeds")
    seeds += [Path(p) for p in sorted((BASE / "in/libtiff").glob("*.tif"))][:5]
    # candidates: source seed + tag mutations + raw byte mutations
    cands = []
    tagvals = {
        0x100: [1,2,3,4,8,16,31,32,33,64,128,216,512,1024,4096,8192,65535],
        0x101: [1,2,3,4,8,16,31,32,33,64,128,274,512,1024,4096,65535],
        0x102: [1,2,4,8,16],
        0x115: [1,2,3,4],
        0x116: [1,2,3,4,8,16,31,32,64,128,512,65535],
        0x112: [1,2,3,4,5,6,7,8],
        0x11c: [1,2],
    }
    for s in seeds:
        data = s.read_bytes()
        cands.append((f"{s.name}", s, []))
        for tag, vals in tagvals.items():
            for val in vals:
                nd = patch_tiff_tag(data, tag, val)
                if nd is None: continue
                p = outdir / "cands" / f"{s.stem}_tag{tag:x}_{val}.tif"
                p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(nd)
                cands.append((p.name, p, []))
        # CLI -w/-h grid on this seed
        for w in [1,2,3,7,16,32,64,100,216,512,1024,4096]:
            for h in [1,2,3,7,16,32,64,100,274,512]:
                cands.append((f"{s.name}_w{w}_h{h}", s, ["-w",w,"-h",h]))
    random.shuffle(cands)
    cands = cands[:max_candidates]
    print(f"[8177] seeds={len(seeds)} candidates={len(cands)} versions={TIFF_VERSIONS}", flush=True)
    def one(item):
        name, seed, extra = item
        for ver in TIFF_VERSIONS:
            binp = tiff_bin(ver)
            if not binp.exists(): continue
            outp = TMP / f"o_{os.getpid()}_{random.randrange(1<<30)}.tif"
            rc, so, se = run(binp, [*extra, str(seed), str(outp)], timeout=5)
            try: outp.unlink()
            except OSError: pass
            ok, kind = is_target_crash(se, "setrow", "global-buffer-overflow")
            if ok:
                hit = outdir / "hits" / ver / name
                hit.parent.mkdir(parents=True, exist_ok=True)
                hit.write_bytes(seed.read_bytes())
                (hit.with_suffix(hit.suffix + ".log")).write_text(se)
                print(f"[8177][HIT] {ver} {name} {kind}", flush=True)
                return (ver, name, kind)
        return None
    hits = []
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        for i, fut in enumerate(cf.as_completed([ex.submit(one, c) for c in cands]), 1):
            r = fut.result()
            if r:
                hits.append(r)
            if i % 500 == 0: print(f"[8177] tested {i}/{len(cands)} hits={len(hits)}", flush=True)
    print(f"[8177] DONE tested={len(cands)} hits={len(hits)}", flush=True)
    return hits

def mutate_dwg(seed, idx):
    data = bytearray(seed)
    n = len(data)
    # first try structure-ish offsets and a few deep offsets, then random
    offs = [0,1,2,3,4,5,6,7,8,9,10,11,12,15,16,24,32,64,128,256,512,1024,2048,4096,8192]
    offs = [o for o in offs if o < n]
    if idx < len(offs)*3:
        o = offs[idx % len(offs)]; v = [0,0xff,0x80][idx % 3]
        data[o] = v
    else:
        r = random.Random(idx ^ n)
        for _ in range(1 + (idx % 3)):
            o = r.randrange(n); data[o] = r.randrange(256)
    return bytes(data)

def profile_9605(workers, max_candidates):
    outdir = OUT / "9605"; outdir.mkdir(parents=True, exist_ok=True)
    ref = BASE / "in/libredwg/CVE-2026-9605.dwg"
    qdir = BASE / ".." / "fuzz/results/aflgo-multi/libredwg/CVE-2026-9605_0.13.3/master/queue"
    qdir = qdir.resolve()
    seeds = []
    if ref.exists(): seeds.append(ref)
    if qdir.is_dir():
        qs = sorted([p for p in qdir.iterdir() if p.is_file() and not p.name.startswith(".")])
        seeds += qs[:max(1, min(1200, len(qs)))]
    # candidates: seeds + mutations
    cands = []
    for i, s in enumerate(seeds):
        cands.append((f"seed_{i}_{s.name}", s, []))
        data = s.read_bytes()
        # a bounded set of byte mutations per seed
        for j in range(8):
            m = mutate_dwg(data, i*17+j)
            p = outdir / "cands" / f"{s.stem}_m{j}.dwg"
            p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(m)
            cands.append((p.name, p, []))
    random.shuffle(cands)
    cands = cands[:max_candidates]
    print(f"[9605] seeds={len(seeds)} candidates={len(cands)} versions={DWG_VERSIONS}", flush=True)
    def one(item):
        name, seed, extra = item
        for ver in DWG_VERSIONS:
            binp = dwg_bin(ver)
            if not binp.exists(): continue
            rc, so, se = run(binp, [str(seed)], timeout=4)
            ok, kind = is_target_crash(se, "bit_read_RC", "heap-buffer-overflow")
            if ok:
                hit = outdir / "hits" / ver / name
                hit.parent.mkdir(parents=True, exist_ok=True)
                hit.write_bytes(seed.read_bytes())
                (hit.with_suffix(hit.suffix + ".log")).write_text(se)
                print(f"[9605][HIT] {ver} {name} {kind}", flush=True)
                return (ver, name, kind)
        return None
    hits = []
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        for i, fut in enumerate(cf.as_completed([ex.submit(one, c) for c in cands]), 1):
            r = fut.result()
            if r: hits.append(r)
            if i % 200 == 0: print(f"[9605] tested {i}/{len(cands)} hits={len(hits)}", flush=True)
    print(f"[9605] DONE tested={len(cands)} hits={len(hits)}", flush=True)
    return hits

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", choices=["8177","9605"], required=True)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--max-candidates", type=int, default=1500)
    a = ap.parse_args()
    if a.profile == "8177": profile_8177(a.workers, a.max_candidates)
    else: profile_9605(a.workers, a.max_candidates)

if __name__ == "__main__":
    main()
