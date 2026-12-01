#!/usr/bin/env python3
"""Dynamic chain-hit audit for C-class no-match CVEs.

This is a read-only observer: it runs reference and target binaries under GDB
with breakpoints on the reference crash chain, and records which stages are hit.
It does NOT modify run_analysis.sh or out/round_r3/.
"""
import argparse, collections, json, os, re, subprocess, sys, time
from pathlib import Path

BASE = Path(__file__).resolve().parent
OUT = BASE / "chain_audit"
LOGS = OUT / "logs"
TMP = Path("/tmp/opencode/chain_validate"); TMP.mkdir(parents=True, exist_ok=True)

# (cve, ref_version, ref_bin, [targets], target_bin_pattern, args, chain_functions, input)
CASES = [
    dict(cve="CVE-2016-10270", ref="4.0.7",
         ref_bin="tiff-versions/tiff-4.0.7/tools/.libs/tiffcp",
         targets=["3.9.3","3.9.4","3.9.5","3.9.6"],
         tgt_bin="tiff-versions/tiff-{v}/tools/.libs/tiffcp",
         args=["-i","{input}","/tmp/chain_out.tif"],
         chain=["TIFFClientOpen","TIFFReadDirectory","TIFFFetchNormalTag","TIFFFillStrip"],
         input="in/libtiff/asarubbo/00074-libtiff-heapoverflow-TIFFFillStrip"),
    dict(cve="CVE-2022-44840", ref="2.38",
         ref_bin="binutils-versions/binutils-2.38/build-asan/binutils/readelf",
         targets=["2.24","2.25","2.26","2.27","2.28","2.29","2.30","2.31","2.31.1","2.32","2.34","2.35","2.35.1","2.36"],
         tgt_bin="binutils-versions/binutils-{v}/build-asan/binutils/readelf",
         args=["-w","{input}"],
         chain=["process_section_headers","find_section_in_set","process_cu_tu_index"],
         input="in/CVE-2022-44840"),
    dict(cve="CVE-2023-1972", ref="2.40",
         ref_bin="binutils-versions/binutils-2.40/build-asan/binutils/objdump",
         targets=["2.35","2.35.1","2.36","2.38"],
         tgt_bin="binutils-versions/binutils-{v}/build-asan/binutils/objdump",
         args=["-x","{input}"],
         chain=["slurp_symtab","_bfd_elf_print_private_bfd_data"],
         input="in/CVE-2023-1972"),
    dict(cve="CVE-2026-86145", ref="10.48",
         ref_bin="pcre2-versions/pcre2-pcre2-10.48/pcre2test",
         targets=["10.00","10.20","10.30"],
         tgt_bin="pcre2-versions/pcre2-pcre2-{v}/pcre2test",
         args=["{input}"],
         chain=["internal_dfa_match"],
         input="in/pcre2/CVE-2026-86145.txt"),
    dict(cve="CVE-2026-15520", ref="0.13.4",
         ref_bin="libredwg-versions/libredwg-0.13.4/programs/dwg2dxf",
         targets=["0.12.4","0.12.5","0.13","0.13.3"],
         tgt_bin="libredwg-versions/libredwg-{v}/programs/dwg2dxf",
         args=["--binary","{input}"],
         chain=["read_2004_compressed_section","decompress_R2004_section"],
         input="in/libredwg/CVE-2026-15520.dwg"),
    dict(cve="CVE-2026-9502", ref="0.13.4",
         ref_bin="libredwg-versions/libredwg-0.13.4/programs/dwgread",
         targets=["0.12.4","0.12.5","0.13","0.13.3"],
         tgt_bin="libredwg-versions/libredwg-{v}/programs/dwgread",
         args=["{input}"],
         chain=["read_2004_compressed_section","decompress_R2004_section"],
         input="in/libredwg/CVE-2026-9502.dwg"),
    dict(cve="CVE-2026-9504", ref="6d6a339",
         ref_bin="libredwg-versions/libredwg-6d6a339/programs/dwggrep",
         targets=["0.12.4","0.12.5","0.13","0.13.3"],
         tgt_bin="libredwg-versions/libredwg-{v}/programs/dwggrep",
         args=[".*","{input}"],
         chain=["match_LTYPE","bit_convert_TU"],
         input="in/libredwg/CVE-2026-9504.dwg"),
]

def gdb_cmds(binp, args, funcs):
    lines = ["set pagination off","set confirm off","set breakpoint pending on","set disable-randomization off","start"]
    for i, fn in enumerate(funcs, 1):
        lines += [f"break {fn}", "commands", "silent", f'printf "CHAIN_HIT {fn}\\n"', "continue", "end"]
    lines += ["continue", "quit"]
    return "\n".join(lines)+"\n"

def run_case(case, ver, is_ref=False):
    binp = BASE / (case["ref_bin"] if is_ref else case["tgt_bin"].format(v=ver))
    inp = BASE / case["input"]
    if not binp.exists():
        return dict(cve=case["cve"], ver=ver, role="ref" if is_ref else "target", status="NO_BIN", bin=str(binp), hits={}, crash="")
    logdir = LOGS / case["cve"]; logdir.mkdir(parents=True, exist_ok=True)
    log = logdir / f"{ver}.log"
    cmd = gdb_cmds(binp, [a.replace("{input}", str(inp)) for a in case["args"]], case["chain"])
    cf = TMP / f"gdb_{os.getpid()}_{abs(hash((case['cve'],ver,is_ref)))%100000}.txt"
    cf.write_text(cmd)
    env = dict(os.environ)
    if str(binp).endswith("/tools/.libs/tiffcp"):
        ver = next((x for x in ["4.0.7"] + case["targets"] if f"tiff-{x}" in str(binp)), "")
        env["LD_LIBRARY_PATH"] = f"{binp.parent}:{BASE}/tiff-versions/tiff-{ver}/libtiff/.libs"
    env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1:symbolize=1:allocator_may_return_null=1"
    words = [str(a.replace("{input}", str(inp))) for a in case["args"]]
    t0=time.time()
    try:
        p = subprocess.run(["gdb","-batch","-nx","-x",str(cf),"--args",str(binp)]+words,
                           stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=90,env=env)
        out = p.stdout.decode("utf-8","replace")
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode("utf-8","replace")+"\nTIMEOUT"
    except Exception as e:
        out = f"RUNERR {e}"
    finally:
        try: cf.unlink()
        except OSError: pass
    hits = collections.Counter(re.findall(r"CHAIN_HIT (\S+)", out))
    crash = ""
    if "ERROR: AddressSanitizer" in out:
        m = re.search(r"ERROR: AddressSanitizer: ([^\n]+)", out); crash = m.group(1).strip() if m else "asan"
    elif "Program received signal" in out:
        m = re.search(r"Program received signal (SIG\w+)", out); crash = m.group(1) if m else "signal"
    status = "CRASH" if crash else "NO_CRASH"
    log.write_text(out)
    return dict(cve=case["cve"], ver=ver, role="ref" if is_ref else "target",
                status=status, bin=str(binp.relative_to(BASE)), hits=dict(hits), crash=crash,
                log=str(log.relative_to(BASE)), secs=round(time.time()-t0,1))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", action="append", default=[])
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    cases = [c for c in CASES if not a.only or c["cve"] in a.only]
    if a.dry_run:
        for c in cases: print(c["cve"], c["targets"])
        return
    results=[]
    for c in cases:
        print(f"[chain] {c['cve']} ref={c['ref']}", flush=True)
        results.append(run_case(c, c["ref"], True))
        for v in c["targets"]:
            r=run_case(c,v,False); results.append(r)
            print(f"  {c['cve']} {v}: {r['status']} hits={r['hits']} crash={r['crash']}", flush=True)
    out = OUT / "chain_results.json"
    out.write_text(json.dumps(results, indent=1))
    print(f"[chain] saved {out}", flush=True)

if __name__ == "__main__": main()
