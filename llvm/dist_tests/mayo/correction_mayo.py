#!/usr/bin/env python3
"""
correction_mayo.py (paired sweep over secret s, multiple public backgrounds p)

Correction-fault query:

    y1 = f_correct(s, p),  y2 = f_faulty(s, p),  Delta(s) = y1 xor y2

    exists s1, s2, alpha1, alpha2  such that  for all r, p:
        Delta(s1) = alpha1  and  Delta(s2) = alpha2  and
        alpha1 != 0  and  alpha2 != 0  and  alpha1 != alpha2

i.e. the fault's divergence Delta(s) is a NONZERO constant across EVERY
background (p, r) for two secret values, but the constant DIFFERS between
them -- so the constant itself depends on (and leaks) the secret. This
strengthens the older single-secret query ("exists one s, alpha != 0:
constant Delta"), which never tied alpha to the secret. Each --dist-dir
holds one single-background secret sweep (correct_sv*.json /
faulty_sv*.json) collected with one public seed p and one ephemeral draw r
(the grid of every seed x every draw; just the seeds without an eph input).
alpha = 0 is excluded (y1 == y2: position unaffected by the fault -- the
ineffective test's territory, not a correction). See
dist_tests/common/correction.py.

Pass at least 2 --dist-dir values; with one, "for all p" is vacuous.

Usage:
    python3 correction_mayo.py \
        --dist-dir test_mayo/mat_add/dist_paired_p0 \
                   test_mayo/mat_add/dist_paired_p1 \
        --out-buf s --active-len 78 --out-word-size 1
"""

import argparse
import glob
import json
import os
import re
import struct

import sys

import numpy as np

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
from dist_tests.common.correction import analyse  # noqa: E402


def decode_words(values, word_size):
    if word_size == 1:
        return list(values)
    if word_size == 4:
        n = len(values) // 4
        return list(struct.unpack(f"<{n}i", bytes(values)))
    raise ValueError(f"unsupported word size {word_size}")


def get_buffer(record, buf_name):
    pre = record.get("pre_transform", {})
    if buf_name in pre and pre[buf_name] is not None:
        return pre[buf_name]
    captured = record.get("captured", {})
    if buf_name in captured and captured[buf_name] is not None:
        return captured[buf_name]
    inputs = record.get("inputs", {})
    if buf_name in inputs:
        return inputs[buf_name]
    outputs = record.get("outputs", {})
    if buf_name in outputs:
        return outputs[buf_name]
    raise KeyError(f"'{buf_name}' not found (inputs={sorted(inputs.keys())}, "
                   f"outputs={sorted(outputs.keys())})")


_FNAME_RE = re.compile(r"correct_sv(\d+)\.json")


def load_sweep(dist_dir, out_buf, active_len, out_word_size):
    """
    Returns delta[sv] = numpy int64 array of length min(active_len,
    len(out_buf)) -- the raw Delta(s) values, NOT booleans, unlike
    ineffective_paired_test.py's d[sv].
    """
    delta = {}
    for cpath in sorted(glob.glob(f"{dist_dir}/correct_sv*.json")):
        basename = os.path.basename(cpath)
        m = _FNAME_RE.search(basename)
        if not m:
            continue
        sv = int(m.group(1))
        fpath = f"{dist_dir}/faulty_sv{sv:02d}.json"

        with open(cpath) as f:
            c = json.load(f)
        with open(fpath) as f:
            fdata = json.load(f)

        co = np.asarray(decode_words(get_buffer(c, out_buf), out_word_size), dtype=np.int64)
        fo = np.asarray(decode_words(get_buffer(fdata, out_buf), out_word_size), dtype=np.int64)
        co = co[:active_len]
        fo = fo[:active_len]

        delta[sv] = np.bitwise_xor(co, fo)

    return delta


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dist-dir", required=True, nargs="+",
                    help="one sweep directory per background (public seed p, eph draw r)")
    ap.add_argument("--out-buf", required=True)
    ap.add_argument("--active-len", type=int, required=True)
    ap.add_argument("--out-word-size", type=int, default=1, choices=[1, 4])
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    if len(args.dist_dir) < 2:
        print("[!] only one --dist-dir (one public background p): "
              "'for all p' is vacuous, every s trivially qualifies.")

    # sweeps[i][sv] = Delta array for public background i
    sweeps = [load_sweep(d, args.out_buf, args.active_len, args.out_word_size)
              for d in args.dist_dir]
    secret_values = sorted(set.intersection(*(set(w) for w in sweeps)))
    if not secret_values:
        raise RuntimeError("no secret value present in every --dist-dir")

    print(f"[i] {len(secret_values)} secret values x {len(sweeps)} "
          f"backgrounds (public seed x ephemeral draw)")

    # --active-len is normally derived from the SECRET buffer's length,
    # which can exceed the OUTPUT buffer's true length; clamp to the
    # actual (already truncated) delta length.
    out_len = min(len(w[sv]) for w in sweeps for sv in secret_values)
    safe_len = min(args.active_len, out_len)
    if safe_len < args.active_len:
        print(
            f"[!] --active-len={args.active_len} exceeds the output buffer "
            f"'{args.out_buf}''s actual length ({out_len}); clamping "
            f"position loop to {safe_len}."
        )

    # deltas[b, s, pos] = Delta of secret_values[s] on background b at pos.
    deltas = np.stack([np.stack([sweeps[b][sv][:safe_len] for sv in secret_values])
                       for b in range(len(sweeps))])          # (B, S, P)
    n_pairs, leak, alpha, valid = analyse(deltas)
    S = len(secret_values)
    total = S * (S - 1) // 2

    for pos in range(safe_len):
        if not (args.verbose or leak[pos]):
            continue
        print("=" * 75)
        # "pos N: X/Y pairs disagree" is parsed by generic_tests_plot.py
        # (X > 0 anywhere in the file == detection).
        print(f"pos {pos}: {int(n_pairs[pos])}/{total} pairs disagree "
              f"(constant nonzero alpha, alpha1 != alpha2)")
        if leak[pos]:
            wit = [(secret_values[i], int(alpha[i, pos]))
                   for i in range(S) if valid[i, pos]]
            shown = 0
            for a_i in range(len(wit)):
                for b_i in range(a_i + 1, len(wit)):
                    s1, a1 = wit[a_i]
                    s2, a2 = wit[b_i]
                    if a1 != a2:
                        print(f"    s1={s1} (alpha1={a1}) vs s2={s2} (alpha2={a2})")
                        shown += 1
                        if shown >= 10:
                            break
                if shown >= 10:
                    break
            if n_pairs[pos] > shown:
                print(f"    ... and {int(n_pairs[pos]) - shown} more")
        print("=" * 75)


if __name__ == "__main__":
    main()
