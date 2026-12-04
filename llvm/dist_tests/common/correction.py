"""Correction-fault decision logic shared by the MAYO / Kyber / Dilithium
tests (offline: correction_<scheme>.py; incremental: early_stop_sweep_unicorn.py).

Correction query (paired sweep, secret-DEPENDENT constant):

    y1 = f_correct(s, r, p),  y2 = f_faulty(s, r, p),  Delta(s, r, p) = y1 (xor|-) y2

    exists s1, s2, alpha1, alpha2 :
        (forall r, p  Delta(s1, r, p) = alpha1) and
        (forall r, p  Delta(s2, r, p) = alpha2) and
        alpha1 != 0 and alpha2 != 0 and alpha1 != alpha2      (so s1 != s2)

i.e. the fault's divergence Delta is a NONZERO constant for a secret value
(identical across every public background p and every ephemeral draw r), but
the constant itself DIFFERS between two secret values -- so observing the
constant leaks the secret. This strengthens the older single-secret
correction query ("exists one s, alpha != 0: forall r,p Delta(s)=alpha",
which never tied alpha to the secret) by demanding two secrets whose
constants disagree.

Both alphas are required nonzero: alpha == 0 means y1 == y2 (the position is
unaffected by the fault for that secret), which is the ineffective test's
territory, not a correction. See dist_tests/common/ineffective.py for the
companion (Delta=0 vs Delta!=0) query.

The sample is a grid of K public seeds p_k x J ephemeral draws r_j (J = 1
without an ephemeral input); "constant" means identical across all K*J
backgrounds. Unlike the ineffective query's per-seed "forall p exists
s1,s2", the correction constant is required identical across every
background (a single global alpha per secret), matching the quantifier order
"exists s1,s2 : forall r,p".
"""

import numpy as np


def const_nonzero_alpha(deltas):
    """deltas: int array (B backgrounds, P positions) for ONE secret value.
    Returns (alpha[P], valid[P]): alpha = deltas[0]; valid[p] is True iff
    Delta is identical across all B backgrounds at position p AND that shared
    constant is nonzero."""
    deltas = np.asarray(deltas, dtype=np.int64)
    alpha = deltas[0]
    valid = (deltas == alpha).all(axis=0) & (alpha != 0)
    return alpha, valid


class CorrectionTracker:
    """Incremental version: feed one swept secret value at a time, each with
    its Delta over all B = K*J backgrounds. Fires the first time two secret
    values both have a constant nonzero Delta at the same position with
    DIFFERENT constants (alpha1 != alpha2)."""

    def __init__(self, n_pos):
        self.first_sv = np.zeros(n_pos, dtype=np.int64)
        self.first_alpha = np.zeros(n_pos, dtype=np.int64)
        self.has_first = np.zeros(n_pos, dtype=bool)
        self._hit = None   # (pos, s1, alpha1, s2, alpha2)

    def update(self, sv, deltas):
        """deltas: int array (B, P') -- this secret value's Delta over the B
        backgrounds (every public seed x every ephemeral draw). P' may be <=
        the n_pos the tracker was built with (the caller clamps to the output
        buffer's real decoded length); only the first P' positions are touched."""
        if self._hit is not None:
            return
        alpha, valid = const_nonzero_alpha(deltas)   # length P'
        n = alpha.shape[0]
        sl = slice(0, n)
        had = self.has_first[sl].copy()              # positions with a stored alpha
        prev_alpha = self.first_alpha[sl].copy()     # before folding this sv in
        # Positions seeing their first constant-nonzero alpha remember it.
        new = valid & ~had
        self.first_sv[sl][new] = sv                  # in-place via the slice view
        self.first_alpha[sl][new] = alpha[new]
        self.has_first[sl] |= valid
        # A disagreement is a position that already had a stored (earlier,
        # different-secret) constant nonzero alpha, and this secret's constant
        # nonzero alpha differs from it.
        differ = valid & had & (alpha != prev_alpha)
        idx = np.flatnonzero(differ)
        if idx.size:
            pos = int(idx[0])
            self._hit = (pos, int(self.first_sv[pos]), int(prev_alpha[pos]),
                         int(sv), int(alpha[pos]))

    def hit(self):
        """None, or (pos, s1, alpha1, s2, alpha2): the first witnessing pair."""
        return self._hit


def analyse(deltas):
    """Offline version. deltas: int array (B backgrounds, S secret values,
    P positions). Returns (n_pairs[P], leak[P], alpha[S,P], valid[S,P]):

      alpha[s,p]  = deltas[0, s, p]
      valid[s,p]  = Delta identical across all B backgrounds at p AND nonzero
      n_pairs[p]  = number of unordered secret-value pairs that are BOTH valid
                    at p with different constants (alpha1 != alpha2)
      leak[p]     = n_pairs[p] > 0
    """
    deltas = np.asarray(deltas, dtype=np.int64)
    B, S, P = deltas.shape
    alpha = deltas[0]                                        # (S, P)
    valid = (deltas == alpha[None]).all(axis=0) & (alpha != 0)   # (S, P)
    n_pairs = np.zeros(P, dtype=np.int64)
    for p in range(P):
        a = alpha[valid[:, p], p]
        if a.size < 2:
            continue
        # #(pairs with differing alpha) = C(n,2) - sum_v C(count_v,2)
        _, counts = np.unique(a, return_counts=True)
        same = int((counts * (counts - 1) // 2).sum())
        n_pairs[p] = a.size * (a.size - 1) // 2 - same
    return n_pairs, n_pairs > 0, alpha, valid
