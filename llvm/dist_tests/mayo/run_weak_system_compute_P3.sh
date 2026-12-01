#!/usr/bin/env bash
#
# run_weak_system_compute_P3.sh — run weak_system_compute_P3.py's
# GF(16)-linearity probe for MAYO, once per faulty gated ELF found under
# build/test_mayo/<func_name>, against that function's correct gated ELF.
#
# The probe's --func is ALWAYS compute_P3, regardless of <func_name>: per
# weak_system_compute_P3.py's own docstring, compute_P3 is the one place in
# MAYO where the secret O legitimately appears quadratically, so it is the
# fixed observation point, no matter where in the call tree a given
# <func_name>'s fault actually lives. <func_name> only selects which
# full_mayo_gated/ ELF pair to test.
#
# With NO <func_name>, EVERY function's faulty ELFs are tested, in one shared
# pool of up to N parallel probes (-j / --jobs, default: nproc). Each probe is
# an independent process writing only its own result dir, so this is safe. A
# probe that times out or errors is recorded and skipped -- it never aborts the
# run (the only reason a whole function is skipped is a missing correct ELF or
# no faulty ELFs).
#
# Building (--build / --no-build):
#   --build      Freshly (re)build this/every function's full_mayo_gated/ ELFs
#                from their .ll with mayo_build.sh before probing. mayo_build.sh
#                wipes build/<gated dir> first, so the gated ELFs are fresh.
#   --no-build   (default) Use the ELFs already under build/test_mayo/<func>/;
#                a function whose correct gated ELF is missing is skipped.
#   Building is only done for the default --elf-dir; with an explicit --elf-dir
#   the tree is assumed prebuilt and --build is ignored for it.
#
# ELF layout assumed (default --elf-dir is build/test_mayo/<func_name>):
#   <elf-dir>/full_mayo_gated/gated_<func_name>.elf  -- the correct build
#   <elf-dir>/**/full_mayo_gated/*.elf               -- every other gated .elf
#                                  (searched recursively) is a faulty variant,
#                                  tested one at a time against the correct build.
#
# For each faulty ELF, the probe's stdout/report are stored in the equivalent
# subdirectory under test_mayo/<func_name>/, e.g.:
#   build/test_mayo/compute_P3/loopOrFuncSkip/full_mayo_gated/gated_compute_P3_fnSkip_P1_times_O_line0.elf
#     -> test_mayo/compute_P3/loopOrFuncSkip/full_mayo_gated/gated_compute_P3_fnSkip_P1_times_O_line0/weak_system_compute_P3_result.txt
#        .../weak_system_compute_P3_report.json
#
# Usage:
#   ./run_weak_system_compute_P3.sh [<func_name>] [--build|--no-build] \
#       [--elf-dir DIR] [--positions POSLIST] [--n-tests N] [--seed N] \
#       [--call-index N] [--min-nonzero N] [--max-nonzero-faulty N] \
#       [-j N] [--timeout S] [--quick-checks N]
#
# --positions defaults to "all"; --n-tests defaults to 1. -j defaults to nproc/2.
# --quick-checks N (probe default 4): randomized linearity pre-check; a probe
# that provably breaks linearity skips the 624-vector basis sweep. 0 = always
# do the full sweep. Nested full_mayo_gated/full_mayo_gated/ (gated_gated_*)
# copies, from re-running fuseback_gen.sh, are ignored.
#
# Examples:
#   ./run_weak_system_compute_P3.sh --build              # ALL functions, fresh gated ELFs
#   ./run_weak_system_compute_P3.sh                      # ALL functions, existing ELFs
#   ./run_weak_system_compute_P3.sh compute_P3 --build   # one function, fresh
#   ./run_weak_system_compute_P3.sh --build --n-tests 4 -j 8

set -uo pipefail

PROBE_FUNC="compute_P3"
GATED_DIR="full_mayo_gated"

# Anchor every path to this script's location so the driver works from any cwd.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PROBE_PY="${SCRIPT_DIR}/weak_system_compute_P3.py"
MAYO_BUILD="${SCRIPT_DIR}/mayo_build.sh"

# func_name is optional: a leading non-"--" argument is the function; otherwise
# every test_mayo/<func>/ directory is run.
FUNC_NAME=""
if [[ $# -gt 0 && "$1" != --* ]]; then
    FUNC_NAME="$1"; shift
fi

ELF_DIR_OVERRIDE=""
POSITIONS="all"
N_TESTS="1"
SEED=""
CALL_INDEX=""
MIN_NONZERO=""
MAX_NONZERO_FAULTY=""
QUICK_CHECKS=""
BUILD=0
# Default: half the logical CPUs (one probe per physical core, leaving the
# machine responsive). Each probe is one single-threaded Unicorn process.
JOBS="$(( $(nproc 2>/dev/null || echo 2) / 2 ))"; [[ "$JOBS" -ge 1 ]] || JOBS=1
TIMEOUT=300

while [[ $# -gt 0 ]]; do
    case "$1" in
        --build) BUILD=1; shift ;;
        --no-build) BUILD=0; shift ;;
        --elf-dir) ELF_DIR_OVERRIDE="$2"; shift 2 ;;
        --positions) POSITIONS="$2"; shift 2 ;;
        --n-tests) N_TESTS="$2"; shift 2 ;;
        --seed) SEED="$2"; shift 2 ;;
        --call-index) CALL_INDEX="$2"; shift 2 ;;
        --min-nonzero) MIN_NONZERO="$2"; shift 2 ;;
        --max-nonzero-faulty) MAX_NONZERO_FAULTY="$2"; shift 2 ;;
        --quick-checks) QUICK_CHECKS="$2"; shift 2 ;;
        -j|--jobs) JOBS="$2"; shift 2 ;;
        --timeout) TIMEOUT="$2"; shift 2 ;;
        *) echo "[!] unrecognized argument: $1" >&2; exit 1 ;;
    esac
done

if ! [[ "$JOBS" =~ ^[0-9]+$ ]] || [[ "$JOBS" -lt 1 ]]; then
    echo "[!] --jobs must be a positive integer (got: ${JOBS})" >&2; exit 1
fi
if ! [[ "$TIMEOUT" =~ ^[0-9]+$ ]]; then
    echo "[!] --timeout must be a non-negative integer (seconds; 0 disables), got: ${TIMEOUT}" >&2; exit 1
fi

# All relative paths are repo-root relative (matching mayo_build.sh's own
# build/test_mayo/... convention), so run from the repo root.
cd "$REPO_ROOT"
[[ -f "$PROBE_PY" ]] || { echo "[!] required script not found: $PROBE_PY" >&2; exit 1; }

EXTRA_ARGS=(--func "$PROBE_FUNC" --positions "$POSITIONS")
[[ -n "$N_TESTS" ]] && EXTRA_ARGS+=(--n-tests "$N_TESTS")
[[ -n "$SEED" ]] && EXTRA_ARGS+=(--seed "$SEED")
[[ -n "$CALL_INDEX" ]] && EXTRA_ARGS+=(--call-index "$CALL_INDEX")
[[ -n "$MIN_NONZERO" ]] && EXTRA_ARGS+=(--min-nonzero "$MIN_NONZERO")
[[ -n "$MAX_NONZERO_FAULTY" ]] && EXTRA_ARGS+=(--max-nonzero-faulty "$MAX_NONZERO_FAULTY")
[[ -n "$QUICK_CHECKS" ]] && EXTRA_ARGS+=(--quick-checks "$QUICK_CHECKS")

# Per-probe wall-clock cap: a hung emulation is killed (SIGTERM, then SIGKILL
# after 10s) and recorded as a timeout, so one bad ELF can't stall the pool.
# --timeout 0 disables it.
TIMEOUT_CMD=()
if [[ "$TIMEOUT" -gt 0 ]]; then
    if command -v timeout >/dev/null 2>&1; then
        TIMEOUT_CMD=(timeout -k 10 "${TIMEOUT}s")
    else
        echo "[!] 'timeout' not found on PATH; running without a per-probe cap" >&2
    fi
fi

# ---------------------------------------------------------------------------
# plan_one_func <func_name> — optionally (re)build the function's gated ELFs,
# resolve its correct gated ELF, and enumerate its faulty gated ELFs, appending
# one job per faulty ELF to the global JOB_* queue. Builds happen here, serially,
# before any parallel probe starts. Returns non-zero (without exiting) on a
# recoverable error so the caller records the function as skipped and moves on.
# ---------------------------------------------------------------------------
plan_one_func() {
    local func_name="$1"
    local src_dir="test_mayo/${func_name}"
    local out_dir="test_mayo/${func_name}"
    local elf_dir elf_dir_default=1
    if [[ -n "$ELF_DIR_OVERRIDE" ]]; then
        elf_dir="$ELF_DIR_OVERRIDE"; elf_dir_default=0
    else
        elf_dir="build/test_mayo/${func_name}"
    fi

    local correct_elf="${elf_dir}/${GATED_DIR}/gated_${func_name}.elf"

    # --build: freshly rebuild every full_mayo_gated/ dir's ELFs from their .ll
    # (mayo_build.sh wipes build/<gated dir> first). Only for the default
    # --elf-dir; an explicit --elf-dir is assumed prebuilt.
    if [[ "$BUILD" -eq 1 && "$elf_dir_default" -eq 1 ]]; then
        [[ -x "$MAYO_BUILD" ]] || { echo "[!] mayo_build.sh not found/executable: $MAYO_BUILD" >&2; return 1; }
        local _gdir _built=0
        echo "[i] ${func_name}: (--build) freshly building all ${GATED_DIR}/ ELFs under ${src_dir} ..."
        while IFS= read -r _gdir; do
            echo "[i]   building ${_gdir}"
            # mayo_build.sh also tries to extract a qemu_witness.json keyed to
            # the TARGET dir's own basename; a ${GATED_DIR}/ subdir has no
            # "${GATED_DIR}.ll", so it returns non-zero AFTER the ELFs are
            # produced. This probe needs no witness, so that non-zero exit is
            # not fatal -- the real check is whether the correct ELF exists below.
            "$MAYO_BUILD" "$_gdir" || echo "[i]   ${_gdir}: build script non-zero (likely witness extraction only) -- continuing" >&2
            _built=$((_built + 1))
        done < <(find "$src_dir" -type d -name "${GATED_DIR}" -not -path "*/${GATED_DIR}/${GATED_DIR}" | sort)
        [[ "$_built" -gt 0 ]] || { echo "[!] ${func_name}: no ${GATED_DIR}/ source dirs under ${src_dir} -- skipping" >&2; return 1; }
    fi

    [[ -d "$elf_dir" ]] || { echo "[!] ${func_name}: elf dir not found: $elf_dir -- skipping (pass --build to compile it)" >&2; return 1; }
    [[ -f "$correct_elf" ]] || { echo "[!] ${func_name}: correct elf not found: $correct_elf -- skipping (pass --build to compile it)" >&2; return 1; }

    local faulty_elfs=()
    while IFS= read -r -d '' f; do
        faulty_elfs+=("$f")
    done < <(find "$elf_dir" -type f -name '*.elf' -path "*/${GATED_DIR}/*" -not -path "*/${GATED_DIR}/${GATED_DIR}/*" -not -samefile "$correct_elf" -print0 | sort -z)

    if [[ ${#faulty_elfs[@]} -eq 0 ]]; then
        echo "[!] ${func_name}: no faulty gated ELFs found under $elf_dir -- skipping" >&2
        return 1
    fi

    echo "[plan] ${func_name}: observation point ${PROBE_FUNC}, ${#faulty_elfs[@]} faulty ELF(s) under ${elf_dir}"

    FUNC_NJOBS["$func_name"]=${#faulty_elfs[@]}
    local faulty_elf rel result_dir
    for faulty_elf in "${faulty_elfs[@]}"; do
        rel="${faulty_elf#${elf_dir}/}"; rel="${rel%.elf}"
        result_dir="${out_dir}/${rel}"
        JOB_FUNC+=("$func_name")
        JOB_CORRECT+=("$correct_elf")
        JOB_FAULTY+=("$faulty_elf")
        JOB_RESULT_DIR+=("$result_dir")
        JOB_REL+=("$rel")
    done
    return 0
}

# ---------------------------------------------------------------------------
# run_one_job <idx> — one independent probe: the correct ELF vs one faulty ELF.
# Reads only immutable ELFs and writes solely into its own per-faulty-ELF result
# dir, so any number may run concurrently. Records its exit code into RC_DIR for
# the ordered summary pass (parallel jobs can't safely share an array).
# ---------------------------------------------------------------------------
run_one_job() {
    local idx="$1"
    local func_name="${JOB_FUNC[$idx]}"
    local correct_elf="${JOB_CORRECT[$idx]}"
    local faulty_elf="${JOB_FAULTY[$idx]}"
    local result_dir="${JOB_RESULT_DIR[$idx]}"
    local rel="${JOB_REL[$idx]}"
    local status
    mkdir -p "$result_dir"
    echo "[start] ${func_name} / ${rel}"
    # Output is redirected (not tee'd) so concurrent probes don't interleave on
    # the console; the full log still lands in the result file.
    # TIMEOUT_CMD (possibly empty) caps the probe's wall-clock time.
    if "${TIMEOUT_CMD[@]}" python3 -u "$PROBE_PY" \
        --correct-elf "$correct_elf" \
        --faulty-elf "$faulty_elf" \
        --report "${result_dir}/weak_system_compute_P3_report.json" \
        "${EXTRA_ARGS[@]}" \
        > "${result_dir}/weak_system_compute_P3_result.txt" 2>&1; then
        status=0
    else
        status=$?
    fi
    # exit 1 = WEAK SYSTEM DETECTED (valid verdict), 0 = no collapse, 2 = emu
    # error, 124/137 = killed by the per-probe timeout.
    echo "$status" > "${RC_DIR}/${idx}.rc"
    echo "[done ] ${func_name} / ${rel} (rc=${status})"
}

# ---------------------------------------------------------------------------
# Single function, or every function directory under test_mayo/ (round3 has no
# mayo.json, so the function list is the set of test_mayo/<func>/ directories).
# ---------------------------------------------------------------------------
if [[ -n "$FUNC_NAME" ]]; then
    FUNCS=("$FUNC_NAME")
else
    [[ -d test_mayo ]] || { echo "[!] test_mayo/ not found under $REPO_ROOT" >&2; exit 1; }
    FUNCS=()
    while IFS= read -r d; do
        FUNCS+=("$(basename "$d")")
    done < <(find test_mayo -mindepth 1 -maxdepth 1 -type d | sort)
    echo "[i] no func_name given: running all ${#FUNCS[@]} function(s) under test_mayo/ (build=${BUILD})"
fi

# Plan pass (serial): (re)build what's needed and resolve the correct ELF for
# every function, collecting one job per (function, faulty ELF) into the queue.
declare -a JOB_FUNC=() JOB_CORRECT=() JOB_FAULTY=() JOB_RESULT_DIR=() JOB_REL=()
declare -A FUNC_NJOBS=()
SKIPPED=()
for func in "${FUNCS[@]}"; do
    plan_one_func "$func" || SKIPPED+=("$func")
done

TOTAL_JOBS=${#JOB_FAULTY[@]}
if [[ "$TOTAL_JOBS" -eq 0 ]]; then
    echo "[!] nothing to run: no faulty ELFs found for any requested function" >&2
    for f in "${SKIPPED[@]}"; do echo "[!] skipped: $f" >&2; done
    exit 1
fi

echo ""
echo "########## weak_system_compute_P3: ${TOTAL_JOBS} probe(s) across $(( ${#FUNCS[@]} - ${#SKIPPED[@]} )) function(s), up to ${JOBS} in parallel ##########"
if [[ ${#TIMEOUT_CMD[@]} -gt 0 ]]; then
    echo "[i] per-probe timeout: ${TIMEOUT}s (SIGKILL +10s); pass --timeout 0 to disable"
fi

RC_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mayo_weak_rc.XXXXXX")"
trap 'rm -rf "$RC_DIR"' EXIT

# Bounded job pool: launch up to JOBS probes at once, throttling with `wait -n`.
active=0
for (( idx = 0; idx < TOTAL_JOBS; idx++ )); do
    run_one_job "$idx" &
    active=$((active + 1))
    if (( active >= JOBS )); then
        wait -n 2>/dev/null || wait
        active=$((active - 1))
    fi
done
wait

# ---------------------------------------------------------------------------
# Ordered summary pass: read back each job's recorded exit code and tally per
# function and overall.
# ---------------------------------------------------------------------------
declare -A FN_DETECTED=() FN_FAILS=()
TOTAL_DETECTED=0
TOTAL_FAILS=0
for (( idx = 0; idx < TOTAL_JOBS; idx++ )); do
    func="${JOB_FUNC[$idx]}"
    status="$(cat "${RC_DIR}/${idx}.rc" 2>/dev/null || echo 2)"
    if [[ "$status" -eq 1 ]]; then
        FN_DETECTED["$func"]=$(( ${FN_DETECTED["$func"]:-0} + 1 ))
        TOTAL_DETECTED=$((TOTAL_DETECTED + 1))
    elif [[ "$status" -ne 0 ]]; then
        FN_FAILS["$func"]=$(( ${FN_FAILS["$func"]:-0} + 1 ))
        TOTAL_FAILS=$((TOTAL_FAILS + 1))
        if [[ "$status" -eq 124 || "$status" -eq 137 ]]; then
            echo "[!] TIMEOUT (>${TIMEOUT}s) for ${JOB_FAULTY[$idx]}" >&2
        else
            echo "[!] probe failed (exit ${status}) for ${JOB_FAULTY[$idx]}" >&2
        fi
    fi
done

echo ""
echo "=========================================================================="
echo "=== weak_system_compute_P3: per-function summary ==="
for func in "${FUNCS[@]}"; do
    [[ -n "${FUNC_NJOBS["$func"]:-}" ]] || continue
    line="[i] ${func}: ${FN_DETECTED["$func"]:-0}/${FUNC_NJOBS["$func"]} ELF(s) flagged a weak-system (linearity) collapse"
    [[ -n "${FN_FAILS["$func"]:-}" ]] && line="${line}, ${FN_FAILS["$func"]} errored/timed out"
    echo "$line"
done

echo ""
echo "=========================================================================="
echo "=== weak_system_compute_P3: ${#FUNCS[@]} function(s), ${#SKIPPED[@]} skipped, ${TOTAL_JOBS} probe(s) ==="
echo "[i] total ELF(s) flagged a weak-system collapse: ${TOTAL_DETECTED}"
echo "[i] per-faulty-ELF results under: test_mayo/<func>/<faulty_elf_relpath>/weak_system_compute_P3_result.txt"
for f in "${SKIPPED[@]}"; do
    echo "[!] skipped: $f" >&2
done

# A per-probe failure/timeout is NOT fatal to the run (we already continued past
# it); exit 2 only signals to the caller that some probes errored, for logging.
if [[ "$TOTAL_FAILS" -gt 0 ]]; then
    echo "[!] ${TOTAL_FAILS} faulty ELF(s) errored out or timed out (not just a verdict)" >&2
    exit 2
fi
