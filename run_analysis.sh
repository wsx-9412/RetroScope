#!/bin/bash
# run_analysis.sh
# Integrated fork-point analysis: compile two versions, read the config's
# execution command, then run lcs_trace.py to locate the fork statement.
#
# Usage:
#   ./run_analysis.sh config_libtiff.py              # GDB only (default)
#   ./run_analysis.sh config_libtiff.py -pt          # polytracker only
#   ./run_analysis.sh config_libtiff.py -full        # GDB + polytracker
#   ./run_analysis.sh config_lame.py
#   ./run_analysis.sh config_audiofile.py
#   ./run_analysis.sh config_jasper.py
#   ./run_analysis.sh config_libxml2.py
#   ./run_analysis.sh config_giflib.py
#   ./run_analysis.sh config_binutils.py
#   ./run_analysis.sh config_freetype.py
#   ./run_analysis.sh config_openjpeg.py
#   ./run_analysis.sh config_libredwg.py
#   ./run_analysis.sh config_libsndfile.py
#   ./run_analysis.sh config_libredwg.py --force-compile  # ignore cached binaries

PROJECT_CONFIG="${1:-config_libtiff.py}"
GDB_MODE=true      # Default: GDB mode (full pipeline)
POLYTRACKER_MODE=false
FULL_MODE=false
DEPRECATED_GDB=false
FORCE_COMPILE=false
shift
while [ $# -gt 0 ]; do
    case "$1" in
        -gdb) 
            DEPRECATED_GDB=true
            GDB_MODE=true
            ;;
        -gdb-only) 
            DEPRECATED_GDB=true
            GDB_MODE=true
            ;;
        -pt) 
            POLYTRACKER_MODE=true
            GDB_MODE=false
            ;;
        -full) 
            FULL_MODE=true
            GDB_MODE=true
            ;;
        --force-compile)
            FORCE_COMPILE=true
            ;;
    esac
    shift
done

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$BASE_DIR"

# tempfile.mkstemp() resolves TMPDIR -> /tmp -> the current directory.  A
# launch shell with TMPDIR set to this repo (or to ".") made the mutation
# stages drop thousands of mutate_*.dxf scratch inputs into the project root,
# where auto_sync.sh's `git add -A` committed them (2.7 GB, commit 5a465e07a).
# Force a real system temp dir so no stage can write scratch files here.
if [ -z "${TMPDIR:-}" ] || [ ! -d "${TMPDIR:-}" ] || [ -z "$(cd "${TMPDIR:-}" 2>/dev/null && pwd)" ]; then
    export TMPDIR=/tmp
else
    _TMPDIR_ABS="$(cd "$TMPDIR" && pwd)"
    case "$_TMPDIR_ABS" in
        "$BASE_DIR"|"$BASE_DIR"/*) export TMPDIR=/tmp ;;
    esac
    unset _TMPDIR_ABS
fi

PROJECT_NAME=$(basename "$PROJECT_CONFIG" .py | sed 's/config_//')
INPUT_FILE_DIR="$BASE_DIR/in"
CONFIG_MODULE="$PROJECT_CONFIG"

# Per-project: reference/target version paths + default input file
case "$PROJECT_NAME" in
    "libtiff")
        REFERENCE_VERSION_PATH="$BASE_DIR/tiff-versions/tiff-4.4.0"
        TARGET_VERSION_PATH="$BASE_DIR/tiff-versions/tiff-4.0.8"
        DEFAULT_INPUT="$INPUT_FILE_DIR/libtiff/CVE-2025-8177.tif"
        EXTRA_ARGS=(--include-exits)
        ;;
"lame")
        REFERENCE_VERSION_PATH="$BASE_DIR/lame-versions/lame-3.99.5"
        TARGET_VERSION_PATH="$BASE_DIR/lame-versions/lame-3.98.4"
        DEFAULT_INPUT="$INPUT_FILE_DIR/CVE-2017-15045"
        # lame 3.98 -> 3.99 restructured the frontend (main -> c_main ->
        # lame_main); full call-path matching never aligns, so match by
        # function name instead.
        EXTRA_ARGS=(--match-level name)
        ;;
    "audiofile")
        REFERENCE_VERSION_PATH="$BASE_DIR/audiofile-versions/audiofile-0.3.6"
        TARGET_VERSION_PATH="$BASE_DIR/audiofile-versions/audiofile-0.3.2"
        DEFAULT_INPUT="$INPUT_FILE_DIR/CVE-2017-6831"
        EXTRA_ARGS=(--include-exits)
        ;;
    "jasper")
        REFERENCE_VERSION_PATH="$BASE_DIR/jasper-versions/jasper-version-1.900.27"
        TARGET_VERSION_PATH="$BASE_DIR/jasper-versions/jasper-version-1.900.24"
        DEFAULT_INPUT="$INPUT_FILE_DIR/CVE-2021-26926"
        EXTRA_ARGS=(--include-exits)
        ;;
    # Convention (see lcs_trace/divergence_analyzer): REFERENCE = the version
    # that CRASHES on the CVE's PoC (vulnerable); TARGET = the version where
    # the crash is unreachable (fixed).  The fork is located in the target.
    # For another CVE, update both paths so one version crashes and the other
    # does not, and pick the matching tool in the config's EXECUTION_CONFIG.
    "libxml2")
        REFERENCE_VERSION_PATH="$BASE_DIR/libxml2-versions/libxml2-2.9.5"
        TARGET_VERSION_PATH="$BASE_DIR/libxml2-versions/libxml2-2.9.4"
        DEFAULT_INPUT="$INPUT_FILE_DIR/CVE-2017-9049"
        EXTRA_ARGS=(--include-exits)
        ;;
    "giflib")
        REFERENCE_VERSION_PATH="$BASE_DIR/giflib-versions/giflib-5.1.1"
        TARGET_VERSION_PATH="$BASE_DIR/giflib-versions/giflib-4.1.6"
        DEFAULT_INPUT="$INPUT_FILE_DIR/CVE-2022-28506"
        EXTRA_ARGS=(--include-exits)
        ;;
    "binutils")
        REFERENCE_VERSION_PATH="$BASE_DIR/binutils-versions/binutils-2.38"
        TARGET_VERSION_PATH="$BASE_DIR/binutils-versions/binutils-2.36"
        DEFAULT_INPUT="$INPUT_FILE_DIR/CVE-2017-8396"
        EXTRA_ARGS=(--include-exits)
        ;;
    "freetype")
        REFERENCE_VERSION_PATH="$BASE_DIR/freetype-versions/freetype-2.11.1"
        TARGET_VERSION_PATH="$BASE_DIR/freetype-versions/freetype-2.5.5"
        DEFAULT_INPUT="$INPUT_FILE_DIR/CVE-2022-27404"
        EXTRA_ARGS=(--include-exits)
        ;;
    
    "openjpeg")
        REFERENCE_VERSION_PATH="$BASE_DIR/openjpeg-versions/v2.5.4"
        TARGET_VERSION_PATH="$BASE_DIR/openjpeg-versions/v2.5.2"
        DEFAULT_INPUT="$INPUT_FILE_DIR/openjpeg/CVE-2018-18088/291554_FlipDeter"
        EXTRA_ARGS=(--include-exits)
        ;;
    "libredwg")
        REFERENCE_VERSION_PATH="$BASE_DIR/libredwg-versions/libredwg-0.13.4"
        TARGET_VERSION_PATH="$BASE_DIR/libredwg-versions/libredwg-0.13.3"
        DEFAULT_INPUT="$INPUT_FILE_DIR/libredwg/CVE-2026-9502.dwg"
        # 0.12 -> 0.13 reorganized decode paths; match by function name.
        EXTRA_ARGS=(--match-level name)
        ;;
    "libsndfile")
        REFERENCE_VERSION_PATH="$BASE_DIR/libsndfile-versions/libsndfile-1.0.26"
        TARGET_VERSION_PATH="$BASE_DIR/libsndfile-versions/libsndfile-1.0.25"
        DEFAULT_INPUT="$INPUT_FILE_DIR/libsndfile/CVE-2024-50612"
        EXTRA_ARGS=(--include-exits)
        ;;
    "libarchive")
        REFERENCE_VERSION_PATH="$BASE_DIR/libarchive-versions/v3.6.0"
        TARGET_VERSION_PATH="$BASE_DIR/libarchive-versions/v3.5.3"
        DEFAULT_INPUT="$INPUT_FILE_DIR/libarchive/CVE-2025-5915/official_2565.rar"
        EXTRA_ARGS=(--include-exits)
        ;;
    "sqlite3")
        REFERENCE_VERSION_PATH="/home/ws/Desktop/sqlite-versions/sqlite3-3.39.2"
        TARGET_VERSION_PATH="/home/ws/Desktop/sqlite-versions/sqlite3-3.34.1"
        DEFAULT_INPUT="$INPUT_FILE_DIR/sqlite3/CVE-2025-7458.sql"
        EXTRA_ARGS=(--include-exits)
        ;;
    "openexr")
        REFERENCE_VERSION_PATH="/home/ws/Desktop/openexr-versions/openexr-3.3.2"
        TARGET_VERSION_PATH="/home/ws/Desktop/openexr-versions/openexr-3.2.12"
        DEFAULT_INPUT="$INPUT_FILE_DIR/openexr/CVE-2025-48071-heap_overflow.exr"
        EXTRA_ARGS=(--include-exits)
        ;;
    "exiv2")
        REFERENCE_VERSION_PATH="/home/ws/Desktop/exiv2-versions/exiv2-0.28.4"
        TARGET_VERSION_PATH="/home/ws/Desktop/exiv2-versions/exiv2-0.27.7"
        DEFAULT_INPUT="$INPUT_FILE_DIR/exiv2/CVE-2025-26623-poc.tiff"
        EXTRA_ARGS=(--include-exits)
        ;;
    "libheif")
        REFERENCE_VERSION_PATH="/home/ws/Desktop/libheif-versions/libheif-1.21.0"
        TARGET_VERSION_PATH="/home/ws/Desktop/libheif-versions/libheif-1.20.0"
        DEFAULT_INPUT="$INPUT_FILE_DIR/libheif/CVE-2026-84450-clap_oversized_ispe_width.avif"
        EXTRA_ARGS=(--include-exits)
        ;;
    "pcre2")
        REFERENCE_VERSION_PATH="/home/ws/Desktop/pcre2-versions/pcre2-pcre2-10.34"
        TARGET_VERSION_PATH="/home/ws/Desktop/pcre2-versions/pcre2-pcre2-10.30"
        DEFAULT_INPUT="$INPUT_FILE_DIR/pcre2/CVE-2026-86145.txt"
        EXTRA_ARGS=(--include-exits)
        ;;
    *)
        echo "Error: unknown project '$PROJECT_NAME'"
        echo "Available: libtiff, lame, audiofile, jasper, libxml2, giflib, binutils, freetype, openjpeg, libredwg, libsndfile, libarchive, sqlite3, openexr, exiv2, libheif, pcre2"
        exit 1
        ;;
esac

# Allow per-run version override (for version-sweep work).  Set RETRO_REF /
# RETRO_TGT to override the reference (vulnerable) / target (non-vulnerable)
# version paths without editing the case statement above.
if [ -n "${RETRO_REF:-}" ]; then REFERENCE_VERSION_PATH="$RETRO_REF"; fi
if [ -n "${RETRO_TGT:-}" ]; then TARGET_VERSION_PATH="$RETRO_TGT"; fi

# Cross-version refactoring/rename detection is enabled for EVERY project so
# that traces from differently-named functions are aligned before the LCS
# (previously only libtiff opted in).
EXTRA_ARGS+=(--refactor-detect)

# Read CVE config from the config file (override defaults if present)
CVE_ID=$(python3 -c "import importlib.util; s=importlib.util.spec_from_file_location('c','$CONFIG_MODULE'); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); print(getattr(m,'CVE_ID','unknown'))")
INPUT_FILE_REL=$(python3 -c "import importlib.util; s=importlib.util.spec_from_file_location('c','$CONFIG_MODULE'); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); print(getattr(m,'INPUT_FILE',''))")
OUTPUT_FILE=$(python3 -c "import importlib.util; s=importlib.util.spec_from_file_location('c','$CONFIG_MODULE'); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); print(getattr(m,'OUTPUT_FILE','/tmp/foo'))")
COMMAND_FORMAT=$(python3 -c "import importlib.util; s=importlib.util.spec_from_file_location('c','$CONFIG_MODULE'); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); print(getattr(m,'COMMAND_FORMAT',''))")

# Resolve input file path (fall back to per-project default if config has none)
if [ -n "$INPUT_FILE_REL" ]; then
    if [[ "$INPUT_FILE_REL" = /* ]]; then
        INPUT_FILE="$INPUT_FILE_REL"
    else
        INPUT_FILE="$BASE_DIR/$INPUT_FILE_REL"
    fi
else
    INPUT_FILE="$DEFAULT_INPUT"
fi

# Intermediate analysis artifacts (diverge/origin/timings JSONs) are NOT
# written into results/ any more: results/ holds only the terminal log of
# each run, grouped as results/<CVE>/<target-version>.log.  Everything else
# goes to a per-run artifact directory (hidden from the repo root).
REF_BASENAME=$(basename "$REFERENCE_VERSION_PATH")
TGT_BASENAME=$(basename "$TARGET_VERSION_PATH")

# Target version label used for the log file name (driver may override).
TGT_VERSION_LABEL="${RETRO_LOG_NAME:-$TGT_BASENAME}"
TGT_VERSION_LABEL=$(printf '%s' "$TGT_VERSION_LABEL" | sed -E 's/^(libredwg-|libxml2-|libsndfile-|audiofile-|giflib-|binutils-|jasper-version-|lame-|tiff-|freetype-|libarchive-v|exiv2-|openexr-|pcre2-pcre2-|openjpeg-|version\.|v)//')

ARTIFACT_DIR="${RETRO_ARTIFACT_DIR:-$BASE_DIR/.retro_artifacts/${CVE_ID}/${TGT_VERSION_LABEL}}"
mkdir -p "$ARTIFACT_DIR"
RESULT_FILE="$ARTIFACT_DIR/${PROJECT_NAME}_fork_result.json"
export RETRO_TIMINGS="$ARTIFACT_DIR/${CVE_ID}_timings.json"

# Per-run fork-flip chain JSON (kept out of results/).
export RETRO_CHAIN_JSON="$ARTIFACT_DIR/${CVE_ID}_fork_flip_chain.json"

# Log: results/<CVE>/<target-version>.log (optional suffix for repeated runs)
LOG_DIR="$BASE_DIR/results/${CVE_ID}"
mkdir -p "$LOG_DIR"
LOG_FILE="${LOG_DIR}/${TGT_VERSION_LABEL}${RETRO_LOG_SUFFIX:-}.log"

# Tee all output to the log file while keeping terminal output
exec > >(tee "$LOG_FILE") 2>&1

echo "=== ${PROJECT_NAME} fork-point analysis ==="
echo "CVE:           $CVE_ID"
echo "Config:        $CONFIG_MODULE"
echo "Reference:     $REFERENCE_VERSION_PATH"
echo "Target:        $TARGET_VERSION_PATH"
echo "Input:         $INPUT_FILE"
echo "Output:        $OUTPUT_FILE"
if [ "$DEPRECATED_GDB" = true ]; then
    echo "Warning: -gdb/-gdb-only flags are deprecated. GDB is now the default."
    echo "         Use -pt for polytracker only, -full for both GDB and polytracker."
fi
echo "Analysis mode: $([ "$POLYTRACKER_MODE" = true ] && echo "Polytracker" || ([ "$FULL_MODE" = true ] && echo "Full (GDB + Polytracker)" || echo "GDB"))"
echo "Result:        $RESULT_FILE"

if [ ! -f "$CONFIG_MODULE" ]; then
    echo "Error: config file $CONFIG_MODULE does not exist"; exit 1
fi
if [ ! -d "$REFERENCE_VERSION_PATH" ]; then
    echo "Error: reference version dir $REFERENCE_VERSION_PATH does not exist"; exit 1
fi
if [ ! -d "$TARGET_VERSION_PATH" ]; then
    echo "Error: target version dir $TARGET_VERSION_PATH does not exist"; exit 1
fi
if [ ! -f "$INPUT_FILE" ]; then
    echo "Error: input file $INPUT_FILE does not exist"; exit 1
fi

# ============================================================================
# Step 1: Compile + LCS trace + Divergence analysis
# ============================================================================
DIVERGE_JSON="$ARTIFACT_DIR/${CVE_ID}.diverge.json"

# Always regenerate - delete old diverge JSON
rm -f "$DIVERGE_JSON"
# Fork-flip iteration status is per-run; stale chains must not leak into
# the final summary of a later run.
rm -f "$RETRO_CHAIN_JSON"
# The dynamic stage's single-byte results are only meaningful for THIS
# target run; delete any stale copy (written by the previous target) so
# the legacy stage below never consumes another version's classification.
rm -f "$ARTIFACT_DIR/${CVE_ID}_origin_mutation.json"
# A previous run may have left a successful/NO_CRASH terminal result for
# this input directory.  Clear it before tracing so a failed new trace can
# never make the final summary consume stale mutation results.
rm -f "$(dirname "$INPUT_FILE")/fork_trace_result.json"

mkdir -p results
POLYTRACKER_OUTPUT="$ARTIFACT_DIR/${CVE_ID}.json"

# Build extra arguments
EXTRA_ARGS_STEP1=("${EXTRA_ARGS[@]}")

# Always skip polytracker inside divergence_analyzer: the PolyTracker offset
# localization is handled separately in Step 3 (and GDB offsets in Step 2).
# Running it here too would build/run the instrumented binary twice.
EXTRA_ARGS_STEP1+=(--no-polytracker)

if [ "$FORCE_COMPILE" = true ]; then
    EXTRA_ARGS_STEP1+=(--force-compile)
    echo "Compilation: forced clean rebuild"
fi

python3 -u run_fork_analysis.py \
    --config "$CONFIG_MODULE" \
    --ref "$REFERENCE_VERSION_PATH" \
    --target "$TARGET_VERSION_PATH" \
    --input "$INPUT_FILE" \
    --output "$POLYTRACKER_OUTPUT" \
    --gdb-timeout 300 \
        "${EXTRA_ARGS_STEP1[@]}"

    if [ $? -ne 0 ]; then
        echo "Fork-point analysis failed!"
        exit 1
    fi

# ============================================================================
# Step 2: GDB dynamic trace - map fork variables to input file offsets
# ============================================================================
if [ "$POLYTRACKER_MODE" = false ]; then
    echo ""
    echo "=== GDB dynamic origin trace (record/replay, fork variables -> input offsets) ==="
    DIVERGE_JSON="$ARTIFACT_DIR/${CVE_ID}.diverge.json"
    ORIGIN_JSON="$ARTIFACT_DIR/${CVE_ID}_origin.json"
    if [ ! -f "$DIVERGE_JSON" ]; then
        echo "Error: $DIVERGE_JSON not found"
        exit 1
    fi
    echo "Using divergence result: $DIVERGE_JSON"
    echo "Origin trace result:       $ORIGIN_JSON"
    # Direct dynamic backward tracing of the fork variables.  The tracer
    # records the target execution with GDB, stops at the fork, and walks
    # backwards to the input read/mmap that produced each value.  If the
    # pipeline binary is ASan-instrumented (record-full cannot replay the
    # sanitizer runtime) the tracer builds a -O0 no-ASan trace binary itself.
    python3 -u dynamic_origin_trace.py \
        --diverge-json "$DIVERGE_JSON" \
        --config "$CONFIG_MODULE" \
        --source-dir "$TARGET_VERSION_PATH" \
        --output "$ORIGIN_JSON" \
        --timeout 900 || true

    DYN_OFFSETS=$(python3 -c "import json;d=json.load(open('$ORIGIN_JSON'));print(len(d.get('offsets') or []))" 2>/dev/null || echo 0)
    echo "Dynamic origin trace input offsets: ${DYN_OFFSETS}"

    # Optional strict fork validation (opt-in; legacy default unchanged).
    # A semantic_static_diff fork is a last-resort static source diff and is
    # explicitly NOT execution-path aware.  If it has no dynamic input origin,
    # it must not silently drive mutation.  With RETRO_STRICT_FORK=1 we either
    # reject it, or replace it with an explicit crash-function fork supplied
    # by RETRO_FORCE_FORK_FILE / _LINE / _VARS.
    FORK_ARGS=()
    if [ -n "${RETRO_FORCE_FORK_FILE:-}" ]; then
        FORK_ARGS+=(--fork-file "$RETRO_FORCE_FORK_FILE")
    fi
    if [ -n "${RETRO_FORCE_FORK_LINE:-}" ]; then
        FORK_ARGS+=(--fork-line "$RETRO_FORCE_FORK_LINE")
    fi
    if [ -n "${RETRO_FORCE_FORK_VARS:-}" ]; then
        # shellcheck disable=SC2206
        FORK_ARGS+=(--variables $RETRO_FORCE_FORK_VARS)
    fi
    if [ "${RETRO_STRICT_FORK:-0}" = "1" ]; then
        _AP=$(python3 -c "import json;d=json.load(open('$DIVERGE_JSON'));print(d.get('analysis_path',''))" 2>/dev/null || true)
        _HAS_FORK=$(python3 -c "import json;d=json.load(open('$DIVERGE_JSON'));print(1 if ((d.get('root_cause_file_b') or d.get('root_cause_file') or d.get('fork_file')) and (d.get('root_cause_line_b') or d.get('root_cause_line') or d.get('fork_line'))) else 0)" 2>/dev/null || echo 0)
        if [ "$_AP" = "semantic_static_diff" ] || [ "$_HAS_FORK" != "1" ]; then
            if [ ${#FORK_ARGS[@]} -eq 0 ]; then
                # Automatic fallback: use the first dynamic call-trace gap to
                # identify the real target-side fork.  No CVE/line hardcoding.
                AUTO_JSON="$ARTIFACT_DIR/${CVE_ID}_auto_dynamic_fork.json"
                python3 auto_dynamic_fork.py \
                    --trace-json "$POLYTRACKER_OUTPUT" \
                    --target-log "$LOG_FILE" \
                    --source-dir "$TARGET_VERSION_PATH" \
                    --output "$AUTO_JSON" >/dev/null 2>&1 || true
                _AUTO_FILE=$(python3 -c "import json;d=json.load(open('$AUTO_JSON'));print(d.get('fork_file') or '')" 2>/dev/null || true)
                _AUTO_LINE=$(python3 -c "import json;d=json.load(open('$AUTO_JSON'));print(d.get('fork_line') or '')" 2>/dev/null || true)
                if [ -n "$_AUTO_FILE" ] && [ -n "$_AUTO_LINE" ]; then
                    RETRO_FORCE_FORK_FILE="$_AUTO_FILE"
                    RETRO_FORCE_FORK_LINE="$_AUTO_LINE"
                    FORK_ARGS=(--fork-file "$RETRO_FORCE_FORK_FILE" --fork-line "$RETRO_FORCE_FORK_LINE")
                    # Feed the dynamically selected fork back into the
                    # divergence JSON so trace_fork_offsets.py does not keep
                    # the old semantic-static function/line/variables.
                    python3 - "$DIVERGE_JSON" "$AUTO_JSON" <<'AUTO_FORK_JSON_PY'
import json, sys
div_path, auto_path = sys.argv[1], sys.argv[2]
div = json.load(open(div_path))
auto = json.load(open(auto_path))
for k in ("fork_file", "fork_line", "root_cause_file", "root_cause_line",
          "fork_statement", "fork_statement_line", "fork_variables"):
    if auto.get(k) is not None:
        div[k] = auto[k]
# The auto resolver returns fork_file/fork_line; the trace reader also
# requires root_cause_* fields.  Populate them explicitly so a divergence
# JSON that had no fork at all can be consumed after the strict-fork rescue.
if auto.get("fork_file"):
    div["fork_file"] = auto["fork_file"]
    div["root_cause_file"] = auto["fork_file"]
    div["root_cause_file_b"] = auto["fork_file"]
    div["ref_fork_file"] = auto["fork_file"]
if auto.get("fork_line"):
    div["fork_line"] = auto["fork_line"]
    div["root_cause_line"] = auto["fork_line"]
    div["root_cause_line_b"] = auto["fork_line"]
if auto.get("fork_statement"):
    div["root_cause_statement_b"] = auto["fork_statement"]
    div["root_cause_statement"] = auto["fork_statement"]
if auto.get("fork_variables"):
    div["variables"] = auto["fork_variables"]
    div["fork_variables"] = auto["fork_variables"]
div["semantic_fork"] = False
div["analysis_path"] = "dynamic_trace_gap"
json.dump(div, open(div_path, "w"), indent=1)
AUTO_FORK_JSON_PY
                    echo "[*] strict fork: auto-selected dynamic-trace fork ${RETRO_FORCE_FORK_FILE}:${RETRO_FORCE_FORK_LINE}."
                else
                    echo "[!] strict fork: no usable fork (analysis_path=${_AP:-unknown}) and auto resolver found no fork; aborting instead of mutating unrelated bytes."
                    exit 4
                fi
            else
                echo "[*] strict fork: replacing non-dynamic/missing fork (analysis_path=${_AP:-unknown}) with forced crash-function fork (${RETRO_FORCE_FORK_FILE:-?}:${RETRO_FORCE_FORK_LINE:-?})."
            fi
        fi
    fi

    SKIP_LEGACY=0
    _DYN_STRONG=0
    if [ "${DYN_OFFSETS:-0}" != "0" ]; then
        # A strong dynamic decision fork is the guard whose outcome split the
        # runs.  Its origin trace can be coarser than the exact IFD field
        # (e.g. it maps the whole mmap/IFD range, not dir->tdir_count), so we
        # keep the legacy call-site stage to map the exact producer field.
        _DYN_STRONG=$(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));f=d.get('dynamic_fork') or {};print('1' if f.get('status')=='decision_fork' and not f.get('weak') and (f.get('diff') or {}).get('strong') else '0')" "$DIVERGE_JSON" 2>/dev/null || echo 0)
    fi
    if [ "${DYN_OFFSETS:-0}" != "0" ] && [ "$_DYN_STRONG" != "1" ]; then
        # Validate the dynamically derived offsets by mutating them and
        # checking whether the target reproduces the reference crash.  If it
        # does, the legacy offset+search stage is not needed.
        echo ""
        echo "=== mutation testing on dynamic origin-trace offsets ==="
        python3 -u - "$DIVERGE_JSON" "$ORIGIN_JSON" "$ARTIFACT_DIR/${CVE_ID}_origin_mutation.json" <<'DYN_MUT_PY'
import json, sys
sys.path.insert(0, '.')
from trace_fork_offsets import test_byte_mutations_compare

diverge_json, origin_json, out_json = sys.argv[1], sys.argv[2], sys.argv[3]
div = json.load(open(diverge_json))
org = json.load(open(origin_json))
offs = set()
for o in (org.get('offsets') or []):
    off, ln = o.get('offset'), o.get('length') or 1
    if off is None:
        continue
    for k in range(off, off + ln):
        offs.add(k)
offs = sorted(offs)[:64]
print('dynamic offsets under test: %s' % ' '.join('0x%x' % o for o in offs),
      flush=True)
if not offs:
    sys.exit(3)
res = test_byte_mutations_compare(
    div.get('binary_b'), div.get('binary_a'), div.get('input_file'),
    div.get('args_b') or [], offs, timeout=60, version=div.get('version_b'))
n = sum(len(i.get('matches') or {})
        for i in res.values() if isinstance(i, dict))
json.dump(res, open(out_json, 'w'), indent=1, default=str)
print('dynamic-offset mutation matches: %d (details: %s)' % (n, out_json),
      flush=True)
sys.exit(0 if n else 3)
DYN_MUT_PY
        if [ $? -eq 0 ]; then
            echo "[*] dynamic origin trace + mutation reproduced the reference crash; legacy stage skipped."
            SKIP_LEGACY=1
        else
            echo "[*] dynamic single-byte sweep did not reproduce the crash; continuing with dynamic pairwise -> directed fields -> combo -> P0 -> static."
        fi
    elif [ "${DYN_OFFSETS:-0}" != "0" ] && [ "$_DYN_STRONG" = "1" ]; then
        echo ""
        echo "[*] Strong dynamic decision fork: coarse dynamic-origin offsets are not mutated;"
        echo "    running the legacy call-site stage to map the exact fork-variable field."
    fi

    if [ "${SKIP_LEGACY:-0}" != "1" ]; then
        echo ""
        echo "=== Dynamic offset mutation continuation (pairwise -> directed fields -> combo -> P0 -> static last) ==="
        # Feed the dynamic stage's single-byte classification (when this
        # run produced one) into the legacy tracer: its active/inert
        # offsets extend the two-offset mutation pool and define the
        # interaction pairs.
        ORIGIN_MUT_ARGS=()
        if [ -f "$ARTIFACT_DIR/${CVE_ID}_origin_mutation.json" ]; then
            ORIGIN_MUT_ARGS=(--origin-mutation "$ARTIFACT_DIR/${CVE_ID}_origin_mutation.json")
        fi
        python3 -u trace_fork_offsets.py \
            --trace-json "$DIVERGE_JSON" \
            ${ORIGIN_MUT_ARGS[@]+"${ORIGIN_MUT_ARGS[@]}"} \
            "${FORK_ARGS[@]}" \
            --timeout 60
        TRACE_RC=$?
        FALLBACK_ONLY=0
        if [ $TRACE_RC -eq 0 ]; then
            echo -e "\n=== GDB trace completed ==="
        else
            # Some target versions reject the input before the reference
            # crash-site line, so the GDB fork trace is impossible.  Do not
            # abort the whole analysis: fall back to the fork-independent
            # format-field mutation and still emit a NO_CRASH_MATCH artifact.
            echo "[!] GDB trace failed (rc=$TRACE_RC); falling back to format-field mutation only."
            FALLBACK_ONLY=1
            python3 -u trace_fork_offsets.py \
                --trace-json "$DIVERGE_JSON" \
                --only-format-fields \
                --timeout 60 || true
        fi

        # ================================================================
        # Fork-flip iteration: ONLY when every mutation stage above found
        # no match (no mutation reproduced the reference crash).  Mutations
        # that flipped the fork guard become the next round's base input
        # and the localization + mutation pipeline is re-run on them, so
        # serial guard chains can be crossed one fork at a time.
        # ================================================================
        TRACE_RESULT_JSON="$(dirname "$INPUT_FILE")/fork_trace_result.json"
        FLIP_MATCH=0
        if [ -f "$TRACE_RESULT_JSON" ]; then
            FLIP_MATCH=$(python3 -c "import json;print(1 if json.load(open('$TRACE_RESULT_JSON')).get('mutation_any_match') else 0)" 2>/dev/null || echo 0)
        fi
        if [ "$FLIP_MATCH" = "0" ] && [ "${SKIP_LEGACY:-0}" != "1" ] && [ "${FALLBACK_ONLY:-0}" != "1" ]; then
            echo ""
            echo "=== Fork-flip iteration (mutation stages found no match) ==="
            FLIP_MAX_CANDIDATES=8
            if [ "$PROJECT_NAME" = "freetype" ]; then FLIP_MAX_CANDIDATES=4; fi
            python3 -u fork_flip_iter.py \
                --config "$CONFIG_MODULE" \
                --ref "$REFERENCE_VERSION_PATH" \
                --target "$TARGET_VERSION_PATH" \
                --input "$INPUT_FILE" \
                --trace-json "$DIVERGE_JSON" \
                --max-rounds 2 \
                --max-candidates "$FLIP_MAX_CANDIDATES" \
                "${EXTRA_ARGS[@]}" \
                && FLIP_ITER_OK=1 || FLIP_ITER_OK=0
            if [ "$FLIP_ITER_OK" = "0" ]; then
                echo ""
                echo "=== Format-field mutation (Step 6h, final resort) ==="
                python3 -u trace_fork_offsets.py \
                    --trace-json "$DIVERGE_JSON" \
                    --only-format-fields \
                    --timeout 60 || true
            fi
        elif [ "${FALLBACK_ONLY:-0}" = "1" ]; then
            echo "[*] Fork-flip iteration skipped (GDB fork trace unavailable)."
        else
            echo "[*] Mutation stages matched the reference crash; fork-flip iteration skipped."
        fi
    fi
fi

# ============================================================================
# Step 3: Polytracker analysis (only in -pt or -full mode)
# ============================================================================
if [ "$POLYTRACKER_MODE" = true ] || [ "$FULL_MODE" = true ]; then
    echo ""
    echo "=== PolyTracker taint analysis ==="
    DIVERGE_JSON="$ARTIFACT_DIR/${CVE_ID}.diverge.json"
    if [ ! -f "$DIVERGE_JSON" ]; then
        echo "Error: $DIVERGE_JSON not found"
        exit 1
    fi

    # Pt-only mode (-pt) skips the GDB step, so tell the inline analysis to
    # reset the mutation output folder itself (in -full mode the GDB step
    # already did it, and Step 3 must append to its results).
    if [ "$POLYTRACKER_MODE" = true ]; then
        export RETRO_PT_ONLY=1
    fi

    python3 -u -c "
import sys, time
sys.path.insert(0, '.')
from polytracker_offsets import locate_offsets
import json, os
from pathlib import Path

with open('$DIVERGE_JSON') as f:
    div = json.load(f)

# Pt-only mode skips the GDB 2nd step, which normally resets the mutation
# output folder; reset it here so only this run's mutated inputs are kept.
if os.environ.get('RETRO_PT_ONLY') == '1':
    from trace_fork_offsets import _reset_mutation_out_dir
    _rd = _reset_mutation_out_dir(div.get('input_file'), div.get('version_b'))
    print(f'[*] Mutation output dir (reset): {_rd}')

# For semantic forks, poly_track_* fields point to the target's variable-read
# site (correct for PolyTracker instrumentation); root_cause_* may point to the
# guard or fork-call-site instead.
pt_file = div.get('poly_track_file') or div.get('root_cause_file_b', div.get('root_cause_file'))
pt_line = div.get('poly_track_line') or div.get('root_cause_line_b', div.get('root_cause_line'))
pt_stmt = div.get('poly_track_statement') or div.get('root_cause_statement_b', '')

_t_loc = time.time()
result = locate_offsets(
    source_dir=div.get('source_dir', '$TARGET_VERSION_PATH'),
    program_name=div.get('program_name', 'tiffcrop'),
    input_file=div.get('input_file', '$INPUT_FILE'),
    fork_function=div.get('root_cause_function', ''),
    fork_source_file=pt_file,
    fork_line=pt_line,
    variables=div.get('variables', []),
    fork_statement=pt_stmt,
    full_args=div.get('args_b', div.get('args_a')),
)
_t_loc = time.time() - _t_loc
try:
    import stage_timing
    stage_timing.record('locate input-file offsets for variables at the fork statement (PolyTracker)', _t_loc)
except Exception:
    print(f'[time] locate input-file offsets for variables at the fork statement (PolyTracker): took {_t_loc:.3f}s')

output_path = '$ARTIFACT_DIR/${CVE_ID}_polytracker_offsets.json'

# Save the PolyTracker result first (before the slow mutation test), so the
# offsets are persisted even if the mutation test is interrupted.
with open(output_path, 'w') as f:
    json.dump(result, f, indent=2)

# --- Byte mutation crash testing on the located offsets ---
# Pointer variables (e.g. TIFF* tif) taint the whole struct, producing noisy
# offsets; value variables (e.g. td_nstrips) yield a small, precise offset set.
# Only test precise variables (<= 16 offsets) to keep the mutation meaningful.
offsets = set()
precise = []
for vname, offs in (result.get('variable_offsets') or {}).items():
    if offs and len(offs) <= 16:
        precise.append((vname, offs))
        for off, length in offs:
            offsets.add(off)
offsets = sorted(offsets)

mutation_results = None
target_bin = div.get('binary_b')
ref_bin = div.get('binary_a')
input_file = div.get('input_file')
if offsets and target_bin and ref_bin and os.path.isfile(target_bin) and os.path.isfile(ref_bin) and input_file:
    print(f'\n=== Byte mutation crash testing ({len(offsets)} offsets '
          f'from {len(precise)} precise variable(s)) ===')
    try:
        from trace_fork_offsets import test_byte_mutations_compare
        mutation_results = test_byte_mutations_compare(
            target_bin, ref_bin, input_file, div.get('args_b') or [],
            offsets, timeout=60, version=div.get('version_b'))
        result['mutation_results'] = mutation_results
    except Exception as e:
        print(f'  [!] Byte mutation testing failed: {e}')
        result['mutation_results'] = {'status': 'error', 'error': str(e)}

    # Persist the mutation results as well.
    with open(output_path, 'w') as f:
        json.dump(result, f, indent=2)

print(f'PolyTracker results saved to: {output_path}')
"
    if [ $? -eq 0 ]; then
        echo -e "\n=== PolyTracker analysis completed ==="
    else
        echo "PolyTracker analysis failed!"
    fi
fi

# ============================================================================
# Final step: post-hoc fork-path verification of the generated PoCs.
# Runs after all mutation stages have finished and audits every produced input
# file independently: does the target binary actually execute the fork
# statement, does the fork condition now evaluate to the reference side, and
# does the reference-compatible crash occur after the fork?
# ============================================================================
FINAL_DIVERGE_JSON="$ARTIFACT_DIR/${CVE_ID}.diverge.json"
if [ -f "$FINAL_DIVERGE_JSON" ]; then
    echo ""
    echo "=== Fork-path verification of generated PoCs (post-hoc) ==="
    python3 -u verify_fork_path.py \
        --trace-json "$FINAL_DIVERGE_JSON" \
        --output "$ARTIFACT_DIR/${CVE_ID}_fork_path_verification.json" \
        --limit 32 --timeout 60 || true
fi

echo -e "\n=== Analysis completed ==="
echo ""

# ================================================================
# Mutation result summary: report whether any mutation stage (or the
# fork-flip iteration) reproduced the reference crash on the target.
# ================================================================
echo "=== Mutation result summary ==="
TRACE_RESULT_JSON="$(dirname "$INPUT_FILE")/fork_trace_result.json"
CHAIN_JSON="$RETRO_CHAIN_JSON"
SUMMARY_PY=$(cat <<'SUMMARY_EOF'
import json, os, sys
tj = os.environ['TRACE_RESULT_JSON']
chain_path = os.environ.get('CHAIN_JSON', '')
chain_success = False
if chain_path and os.path.isfile(chain_path):
    try:
        chain_success = (json.load(open(chain_path)).get('status') == 'success')
    except Exception:
        pass
if not os.path.isfile(tj):
    print('  no fork_trace_result.json — the mutation stages did not run')
    sys.exit(0)
d = json.load(open(tj))
m = bool(d.get('mutation_any_match')) or chain_success
print('  reproduced the reference crash on the target: %s'
      % ('YES' if m else 'no')
      + ('  (via fork-flip iteration)' if (chain_success
          and not d.get('mutation_any_match')) else ''))
fc = d.get('field_combo_results') or {}
ff = d.get('format_field_results') or {}
print('  matches per stage:')
print('    single-byte (Step 6):  %d' % sum(
    len((i.get('matches') or {})) for i in (d.get('crash_results') or {}).values()
    if isinstance(i, dict)))
print('    pairwise   (Step 6b):  %d' % sum(
    len((i.get('matches') or {})) for i in (d.get('pairwise_results') or {}).values()
    if isinstance(i, dict)))
print('    field-combo (Step 6g, fork-variable fields): %d' % len(fc.get('matches') or []))
_mc = d.get('multi_combo_results') or {}
print('    k-combo    (Step 6e):  %d' % (
    sum(len((i.get('matches') or {})) for i in _mc.values()
        if isinstance(i, dict)) + (1 if _mc.get('match') else 0)))
print('    format fields (Step 6h, final resort):       %d' % len(ff.get('matches') or []))
flips = len((fc.get('flips') or [])) + len((ff.get('flips') or []))
if flips:
    print('  fork flips recorded: %d' % flips)
SUMMARY_EOF
)
TRACE_RESULT_JSON="$TRACE_RESULT_JSON" CHAIN_JSON="$CHAIN_JSON" python3 -c "$SUMMARY_PY"

if [ -f "$CHAIN_JSON" ]; then
    python3 -c "
import json
d = json.load(open('$CHAIN_JSON'))
if d.get('status') == 'success':
    print('  fork-flip iteration: SUCCESS')
    for s in d.get('chain') or []:
        if s.get('source') == 'format-fields':
            print('    round %d format-fields resort -> %s' % (s['round'], s['input']))
            continue
        desc = ' '.join('0x%x->0x%02x' % (o, v) for o, v in s.get('changes') or [])
        mch = s.get('match_changes')
        if mch:
            mdesc = ' '.join('0x%x->0x%02x' % (o, v) for o, v in mch)
            print('    round %d cand %d: flip %s; match %s [%s] -> %s' % (
                s['round'], s['candidate'], desc, mdesc, s.get('match_stage'), s['input']))
        else:
            print('    round %d cand %d: flip %s -> %s' % (
                s['round'], s['candidate'], desc, s['input']))
else:
    print('  fork-flip iteration: %s (%s)' % (d.get('status'), d.get('note', '')))
"
else
    echo "  fork-flip iteration: not attempted"
fi
echo ""
echo "=== Timing summary (since compilation finished) ==="
python3 -c "
import json, time
try:
    d = json.load(open('$RETRO_TIMINGS'))
    print(f'total time (after compilation): {time.time() - d[\"t0\"]:.3f}s')
    print('stages:')
    for s in d['stages']:
        extra = f' (took {s[\"duration\"]:.3f}s)' if 'duration' in s else ''
        print(f'  {s[\"stage\"]}: cumulative {s[\"elapsed\"]:.3f}s{extra}')
    print(f'details saved to: $RETRO_TIMINGS')
except Exception as e:
    print(f'failed to read the timing file $RETRO_TIMINGS: {e}')
"
