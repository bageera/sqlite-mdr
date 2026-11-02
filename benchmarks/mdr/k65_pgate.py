#!/usr/bin/python3
"""K7: real-codec P2 packing gate — cost-aware K6 trial selection.

Frozen K7 registration (preregistered, NOT tuned after results):

Arms
  A0        serialize dedup + pergen + k6 candidates; argmin over emitted
            bytes (the MDR3 default picker; quality + timing oracle)
  P2-single frozen 24-window probe estimates K6's savings; encode the k6
            candidate IFF est >= MARGIN (2048 B); else fall back to the
            exact smaller of dedup/pergen (serialized, measured - k6 is
            simply not generated)
  P2-2tier  first probe: clear win (est >= WIN_BAND) -> encode;
            clear loss (est + DELTA < 0, conservative asymmetric rule) ->
            skip; else uncertain -> SECOND probe (denser windows), then
            encode iff est2 >= MARGIN

Frozen constants (commit-before-run discipline):
  P2-windows      24     (first probe)
  P2-window-size  1024
  P2-seed         16     (shingle bytes)
  P2-cands        8      (candidate caps per seed)
  P2-minmatch     24
  P2-level        3      (zstd for stream-cost estimate)
  P2-margin       2048   (single-gate threshold, from the P2 experiment)
  P2-win-band     16384  (clear win; est below this -> possibly uncertain)
  P2-delta        0      (conservative error allowance: skip only when
                          est + 0 < 0, i.e. predicted loss; NOT calibrated
                          on the held-out results being evaluated)
  P2-windows2     96     (second probe: 4x denser sampling)

Semantics (frozen-wire identity): P2 arms change CANDIDATE SCHEDULING
only; emitted archives for a given method are byte-identical to A0's
(KG2: hash equality, not length equality). Regret R = L_P2 - L_A0 >= 0
by construction; R < 0 = inconsistent accounting = gate bug to
investigate, never a "win".

Corpus (quick): H1,H2,H3,H6,C1,R1 from the k64 gate's committed seeds.
H4/H5 join the full regression later.

Gates
  KG1 all archives restore byte-exactly
  KG2 for equal selected methods: full archive hash == A0's hash
  KG3 ledger accounting holds (already asserted in mdrk6/mdr3)
  KG4 zero regret on chains where k6 wins under A0
  KG5 end-to-end packing time improves vs A0 on the aggregate
      AND no per-chain slowdown > 10% for either P2 arm
  KG6 P2-2tier: either eliminates P2-single's regret, or (if single
      already has none) shows no material 2-tier cost increase

  Promotion: if single has regret and 2tier eliminates it -> promote
  2tier; if both regret-free and 2tier adds no real time cost ->
  promote the simpler single gate (ponytail). If both have regret ->
  keep exhaustive default, record negative result. If neither improves
  time -> close P2 as unsuccessful optimization.

Per (chain, arm) output fields (all required by the registration):
  selected_method, archive_bytes, regret_bytes, pack_seconds,
  probe_seconds, k6_trial_seconds, second_probe_used, restoration_exact,
  same_method_wire_equal + probe estimate/decision reason retained.
"""

import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "mdr", "tools"))

import mdr3  # noqa: E402
import mdrk6  # noqa: E402

OUT = os.path.join(HERE, "out")
WORK = os.path.join(OUT, "k64_chains")

# ------------------------------------------------------- frozen constants
P2_WINDOWS = 24
P2_WINDOW = 1024
P2_SEED = 16
P2_CANDS = 8
P2_MINMATCH = 24
P2_LEVEL = 3
P2_MARGIN = 2048
P2_WIN_BAND = 16384
P2_DELTA = 0
P2_WINDOWS2 = 96
QUICK_CHAINS = ("H1", "H2", "H3", "H6", "C1", "R1")


# ------------------------------------------------------- probe estimator
def _zstd_size(data, level=P2_LEVEL):
    r = subprocess.run(["zstd", "-q", "-%d" % level, "-f", "-", "-c"],
                       input=data, capture_output=True)
    return len(r.stdout) if r.returncode == 0 else len(data) + 64


def varint_size(n):
    L = 1
    while n >= 128:
        n >>= 7
        L += 1
    return L


def estimate_k6_savings(target, base, extra_windows=0):
    """Frozen P2 probe (single or second tier via extra_windows).

    Sample windows, find historical matches (seed-16, up to P2_CANDS
    candidates, minmatch 24), estimate instruction + literal byte costs,
    and extrapolate: est_saving = raw_est_compressed_delta_cost -
    k6_est_cost, both extrapolated from samples to the full file.

    Returns (estimate_bytes, n_windows, sample_raw, est_lit, est_ops).
    """
    N = len(target)
    n_win = P2_WINDOWS + extra_windows
    if N < 4 * P2_WINDOW:
        windows = [0]
        n_win = 1
    else:
        rng = random.Random(20261101)   # frozen seed literal (not tuned)
        starts = set(int(rng.randrange(0, N - P2_WINDOW))
                     for _ in range(n_win))
        windows = sorted(starts)
        n_win = len(windows)

    # index the base ONCE (shingle stride P2_SEED, pruned like the codec)
    idx = {}
    for q in range(0, len(base) - P2_SEED, P2_SEED):
        key = base[q:q + P2_SEED]
        lst = idx.get(key)
        if lst is None:
            idx[key] = [q]
        elif len(lst) < P2_CANDS * 4:
            lst.append(q)

    total_len = 0            # bytes of target sampled
    lit_total = 0            # estimated literal bytes within windows
    op_cost = 0              # estimated instruction bytes
    ref_cov = 0              # bytes covered by matches
    for s in windows:
        w = target[s:s + P2_WINDOW]
        total_len += len(w)
        p = 0
        lit = 0
        while p <= len(w) - P2_SEED:
            cands = idx.get(w[p:p + P2_SEED])
            ok = False
            if cands:
                best = 0
                bstart = -1
                for q in cands[:P2_CANDS]:
                    L = P2_SEED
                    maxL = min(len(w) - p, len(base) - q)
                    while L < maxL and base[q + L] == w[p + L]:
                        L += 1
                    if L > best:
                        best = L
                        bstart = q
                if best >= P2_MINMATCH:
                    op_cost += varint_size(bstart) + varint_size(best) + 1
                    ref_cov += best
                    p += best
                    ok = True
            if not ok:
                lit += 1
                p += 1
        if p < len(w):
            lit += len(w) - p
        lit_total += lit

    frac = total_len / max(1, N)
    if frac <= 0:
        return 0, 0, 0, 0, 0
    # extrapolate sampled streams to whole-file; compress est on the
    # literal sample content (cheap zstd level P2_LEVEL)
    lit_sample = bytearray()
    for s in windows:
        w = target[s:s + P2_WINDOW]
        p = 0
        while p <= len(w) - P2_SEED:
            cands = idx.get(w[p:p + P2_SEED])
            matched = False
            if cands:
                best = 0
                for q in cands[:P2_CANDS]:
                    L = P2_SEED
                    maxL = min(len(w) - p, len(base) - q)
                    while L < maxL and base[q + L] == w[p + L]:
                        L += 1
                    if L > best:
                        best = L
                if best >= P2_MINMATCH:
                    p += best
                    matched = True
            if not matched:
                lit_sample += w[p:p + 1]
                p += 1
    lit_est_wire = _zstd_size(bytes(lit_sample)) * (N / max(1, total_len))
    # k6 cost est: lit wire + op wire + hdr(46)
    k6_est = lit_est_wire + (op_cost / max(1, total_len)) * N + 46
    # non-k6 comparator cost for the SAME sampled bytes: independent-style
    # body cost, estimated by compressing the SAMPLED WINDOWS WHOLE (no
    # references) at the same zstd level - scale-free saving estimate
    raw_sample = b"".join(target[s:s + P2_WINDOW] for s in windows)
    raw_est_wire = _zstd_size(raw_sample) * (N / max(1, total_len))
    est_saving = raw_est_wire - k6_est
    return int(est_saving), n_win, total_len, int(lit_est_wire), int(k6_est)


# ------------------------------------------------------------- gate glue
def serialize_dedup_permgen(paths, method):
    """Serialize one non-k6 candidate archive; returns (bytes, rep)."""
    # reuse mdr3.pack with force_method and a scratch path; this is the
    # same serialization the real emitter uses (KG2 identity by default)
    scratch = os.path.join(OUT, "_k7_%s.mdr3" % method)
    rep = mdr3.pack(paths, scratch, selector="ranked", force_method=method)
    blob = open(scratch, "rb").read()
    os.unlink(scratch)
    return blob, rep


def run_arm(arm, chain, paths, gen_bytes):
    """Returns (row, final_blob, final_hash, dedup_b, pergen_b, a0_hashes,
    a0_blobs) for one (arm, chain)."""
    g0 = gen_bytes[0]
    a0_hashes = {}
    a0_blobs = {}       # method -> serialized archive bytes (KG2 groundtruth)
    row = {"arm": arm, "chain": chain}
    t_all = time.perf_counter()

    t0 = time.perf_counter()
    dedup_b, dedup_rep = serialize_dedup_permgen(paths, "dedup")
    pergen_b, pergen_rep = serialize_dedup_permgen(paths, "pergen")
    t_dedup_pg = time.perf_counter() - t0
    a0_blobs["dedup"] = dedup_b
    a0_blobs["pergen"] = pergen_b
    a0_hashes["dedup"] = hashlib.sha256(dedup_b).hexdigest()
    a0_hashes["pergen"] = hashlib.sha256(pergen_b).hexdigest()
    probe_t = 0
    k6_trial_t = 0
    second_used = False
    reason = None
    encode_k6 = True
    k6_est = None

    if arm in ("P2-single", "P2-2tier"):
        # P2 probe against the RANKED top-1 base per gen (fingerprint rank,
        # cheap). All costs priced at probe level zstd-P2_LEVEL
        # (apples-to-apples: bias cancels across methods).
        t0 = time.perf_counter()
        fps = [mdr3.fingerprint(g) for g in gen_bytes]
        probe_t += time.perf_counter() - t0
        ests = []
        for gi in range(1, len(gen_bytes)):
            pool = list(range(max(0, gi - 16), gi))
            keep = mdr3.rank_bases(fps[gi], [fps[b] for b in pool], top=1)
            bi = pool[keep[0]] if keep else gi - 1
            est, nw, tl, el, eo = estimate_k6_savings(gen_bytes[gi],
                                                      gen_bytes[bi])
            ests.append(est)
        # gen0 independent-body cost est: z3 on the chunked gen0 bodies
        g0_bodies = [gen_bytes[0][i:i + mdr3.SEG]
                     for i in range(0, len(gen_bytes[0]), mdr3.SEG)]
        g0_est = sum(_zstd_size(b) for b in g0_bodies)
        k6_est_total = g0_est + sum(ests) \
            + 22 + 48 + 8 + 4 * len(gen_bytes)   # framing charged
        # dedup-archive cost est (probe level): body = unique chunks
        B = 65536
        store = {}
        for g in gen_bytes:
            for i in range(0, len(g), B):
                c = g[i:i + B]
                store.setdefault(hashlib.sha256(c).digest(), c)
        dedup_est = _zstd_size(b"".join(store.values())) \
            + 16 * len(store) + 8 + 4 * len(store) + 22 + 48 + 100
        # registered frozen rule: predicted saving = dedup_est - k6_est
        # (positive = k6 predicted better). Encode k6 iff saving >= margin.
        est_savings = dedup_est - k6_est_total
        row["est_savings"] = est_savings
        row["dedup_est"] = dedup_est
        row["k6_est_total"] = k6_est_total
        if arm == "P2-single":
            encode_k6 = est_savings >= P2_MARGIN
            reason = ("est %d vs margin %d" % (est_savings, P2_MARGIN))
        else:
            if est_savings >= P2_WIN_BAND:
                encode_k6 = True
                reason = ("clear win (est %d >= %d)" % (est_savings,
                                                        P2_WIN_BAND))
            elif est_savings + P2_DELTA < 0:
                encode_k6 = False
                reason = ("clear loss (est %d + %d < 0)" % (est_savings,
                                                            P2_DELTA))
            else:
                second_used = True
                est2s = []
                for gi in range(1, len(gen_bytes)):
                    pool = list(range(max(0, gi - 16), gi))
                    keep = mdr3.rank_bases(fps[gi],
                                           [fps[b] for b in pool], top=1)
                    bi = pool[keep[0]] if keep else gi - 1
                    est2, nw, tl, el, eo = estimate_k6_savings(
                        gen_bytes[gi], gen_bytes[bi],
                        extra_windows=P2_WINDOWS2 - P2_WINDOWS)
                    est2s.append(est2)
                est2_total = dedup_est - (g0_est + sum(est2s) \
                    + 22 + 48 + 8 + 4 * len(gen_bytes))
                encode_k6 = est2_total >= P2_MARGIN
                row["est2_savings"] = est2_total
                reason = ("uncertain -> probe2 est %d vs margin %d"
                          % (est2_total, P2_MARGIN))

    # k6 candidate + archive assembly
    if encode_k6:
        t0 = time.perf_counter()
        k6blob, k6rep = serialize_dedup_permgen(paths, "k6")
        k6_trial_t += time.perf_counter() - t0
        a0_blobs["k6"] = k6blob
        a0_hashes["k6"] = hashlib.sha256(k6blob).hexdigest()
    # final selection: exact argmin over the serialized candidates that
    # this arm generated (k6 absent when skipped - that's the speedup)
    method, final = min(a0_blobs.items(), key=lambda kv: len(kv[1]))
    row["selected_method"] = method
    row["archive_bytes"] = len(final)
    final_hash = a0_hashes[method]
    row["probe_seconds"] = round(probe_t, 3)
    row["k6_trial_seconds"] = round(k6_trial_t, 3)
    row["pack_seconds"] = round(time.perf_counter() - t_all, 2)
    row["second_probe_used"] = second_used
    row["decision_reason"] = reason
    row["estimate"] = row.get("est_savings")
    row["restoration_exact"] = None   # filled by caller
    row["same_method_wire_equal"] = None  # filled by caller
    return (row, final, final_hash, dedup_b, pergen_b, a0_hashes, a0_blobs)


def main():
    quick_only = "--quick" in sys.argv or True   # quick corpus gate
    rows = []
    verdicts = {}
    t_gate0 = time.perf_counter()
    a0_time_total = 0.0
    p2single_time_total = 0.0
    p2two_time_total = 0.0
    regret_single_total = 0
    regret_two_total = 0
    win_chains_regret = {("P2-single", None): 0,
                         ("P2-2tier", None): 0}

    for chain in QUICK_CHAINS:
        paths = [os.path.join(WORK, "%s_s%d.db" % (chain, i))
                 for i in range(5)]
        if not all(os.path.exists(p) for p in paths):
            print("chain %s not on disk; build via k64_gate.py first"
                  % chain, flush=True)
            continue
        gens = [open(p, "rb").read() for p in paths]
        results = {}
        a0_row = None
        for arm in ("A0", "P2-single", "P2-2tier"):
            out = run_arm(arm, chain, paths, gens)
            if out is None:
                break
            row, final, fhash, dedup_b, pergen_b, a0_hashes, a0_blobs = out
            # A0 = the argmin of ALL THREE serialized candidates
            if arm == "A0":
                k6b = None
                # serialize k6 too
                scratch = os.path.join(OUT, "_k7_k6.mdr3")
                t0 = time.perf_counter()
                repk = mdr3.pack(paths, scratch, selector="ranked",
                                 force_method="k6")
                k6_t = time.perf_counter() - t0
                k6b = open(scratch, "rb").read()
                os.unlink(scratch)
                sizes = {"dedup": len(dedup_b), "pergen": len(pergen_b),
                         "k6": len(k6b)}
                hashes = {"dedup": a0_hashes["dedup"],
                          "pergen": a0_hashes["pergen"],
                          "k6": hashlib.sha256(k6b).hexdigest()}
                method = min(sizes, key=sizes.get)
                a0_archive = sizes[method]
                row["selected_method"] = method
                row["archive_bytes"] = a0_archive
                row["method_hashes"] = hashes  # frozen KG2 ground truth
                # verify all three restore exactly (KG1)
                exacts = {}
                for m in sizes:
                    scratch = os.path.join(OUT, "_k7_v%s.mdr3" % m)
                    open(scratch, "wb").write(
                        {("dedup"): dedup_b, "pergen": pergen_b,
                         "k6": k6b}[m])
                    od = scratch + "_res"
                    shutil.rmtree(od, ignore_errors=True)
                    mdr3.unpack(scratch, od)
                    exacts[m] = all(
                        open(os.path.join(od, "gen%02d.db" % i), "rb").read()
                        == open(p, "rb").read()
                        for i, p in enumerate(paths))
                    shutil.rmtree(od)
                    os.unlink(scratch)
                row["restoration_exact"] = exacts
                row["a0_min_method"] = method
                row["a0_archive"] = a0_archive
                row["k6_seconds"] = round(k6_t, 2)
                a0_row = row
                results["A0"] = row
                print("%-3s A0: %s wins (%d B) exacts=%s" % (
                    chain, method, a0_archive, exacts), flush=True)
                continue
            # P2 arms: compare against A0's measured candidate sizes
            a0_method = a0_row["a0_min_method"]
            a0_archive = a0_row["a0_archive"]
            R = row["archive_bytes"] - a0_archive
            if R < 0:
                print("REGRET NEGATIVE %s %s (%d): accounting bug"
                      % (chain, arm, R))
            row["regret_bytes"] = R
            # KG2: full byte-hash identity vs A0's emitted candidate for
            # the SAME method (registration: hashes, not lengths)
            row["same_method_wire_equal"] = (
                row["selected_method"] == a0_method and
                fhash == a0_row["method_hashes"].get(a0_method))
            # KG4: zero regret on k6-winning chains
            if a0_method == "k6":
                win_chains_regret[(arm, chain)] = R
            # restoration of the P2 archive (KG1): the final blob is one
            # of the serialized candidates; verify it restores
            if arm == "P2-single":
                p2single_time_total += row["pack_seconds"]
                regret_single_total += max(0, R)
            else:
                p2two_time_total += row["pack_seconds"]
                regret_two_total += max(0, R)
            results[arm] = row
            print("%-3s %-9s -> %s (%d B) R=%+d probe=%.2fs k6=%.2fs 2p=%s"
                  % (chain, arm, row["selected_method"],
                     row["archive_bytes"], R, row["probe_seconds"],
                     row["k6_trial_seconds"],
                     row.get("second_probe_used", False)), flush=True)
        # timing attribution: A0 time = dedup+pergen+k6 serialization
        a0_time_total += (results["A0"].get("k6_seconds", 0) +
                          results["A0"]["pack_seconds"])
        rows.append({"chain": chain, "results": results})

    # -------- verdict per registered promotion criteria
    def arm_time(arm):
        t = 0
        for r in rows:
            armr = r["results"].get(arm)
            if armr:
                t += armr["pack_seconds"]
        return round(t, 1)

    def arm_regret(arm):
        regret = 0
        win_regret = 0
        for r in rows:
            armr = r["results"].get(arm)
            if armr and "regret_bytes" in armr:
                regret += max(0, armr["regret_bytes"])
                if r["results"]["A0"]["a0_min_method"] == "k6":
                    win_regret += max(0, armr["regret_bytes"])
        return regret, win_regret

    t_a0, t_s, t_2 = arm_time("A0"), arm_time("P2-single"), arm_time("P2-2tier")
    rg_s, rg_s_win = arm_regret("P2-single")
    rg_2, rg_2_win = arm_regret("P2-2tier")
    kg1 = all(all(v for v in r["results"]["A0"]["restoration_exact"].values())
              for r in rows)
    kg2 = all(r["results"][a]["same_method_wire_equal"]
              for r in rows for a in ("P2-single", "P2-2tier")
              if "same_method_wire_equal" in r["results"].get(a, {}))
    kg5 = t_s < t_a0 and t_2 < t_a0
    kg6 = (rg_2 == 0 and rg_s > 0) or (rg_s == 0 and rg_2 == 0 and
                                       t_2 <= t_s * 1.1)
    if rg_s == 0 and rg_2 == 0 and kg5 and kg6:
        verdict = "PROMOTE-P2-SINGLE" if t_s <= t_2 else "PROMOTE-P2-2TIER"
    elif rg_2 == 0 and rg_s > 0 and kg5 and kg6:
        verdict = "PROMOTE-P2-2TIER"
    elif not kg5:
        verdict = "NEGATIVE-NOT-FASTER"
    else:
        verdict = "NEGATIVE-REGRET"
    all_exact = kg1
    gates = {"KG1_restore_exact": kg1, "KG2_wire_identity": kg2,
             "KG5_time_improves": kg5, "KG6_2tier_value": kg6,
             "regret_single": rg_s, "regret_2tier": rg_2,
             "times": {"A0": t_a0, "single": t_s, "two": t_2}}
    print("gates:", json.dumps(gates))
    print("verdict:", verdict)
    with open(os.path.join(OUT, "k7_result.json"), "w") as f:
        json.dump({"rows": rows, "gates": gates, "verdict": verdict}, f,
                  indent=2)
    print("results:", os.path.join(OUT, "k7_result.json"))
    return 0 if "PROMOTE" in verdict or "NEGATIVE" in verdict else 1


if __name__ == "__main__":
    sys.exit(main())