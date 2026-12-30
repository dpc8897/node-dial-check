#!/usr/bin/env python3
"""Auto closed loop (public repo) with a reserve pool (chen 2026-12-30).

Dial JP formal pool (12). On dead>=2 / blocked exit / pool<12 / force,
top up FIRST from the reserve pool: reserve nodes were admitted under
the exact same screening as formal nodes (replenish(): risk-clean,
fraud known <30, proxycheck risk 0 when it answers, dial + re-dial
stable, blocked exits never admitted), stored encrypted in state.enc
as reserve.json next to jp.yaml/seen.json. The private bridge only
reads jp.yaml from the bundle, so the extra file is compatible.
Top-up re-dials keepers + reserve in parallel and re-checks dialed
exits (blocked / proxycheck-marked / ip-api proxy / fraud>=30 drop;
unknown source keeps an already-verified node, same seed rule as
before), so a top-up round takes seconds-to-a-minute instead of a
fresh screen. Only if the reserve cannot cover the shortfall does a
fresh replenish() screen run, and it screens shortfall + reserve
deficit in one pass. In quiet rounds the spare budget pre-screens
the reserve back to RESERVE_TARGET and spot-checks the oldest
reserve nodes, so the reserve is ready before it is needed.

Hard caps: the formal replenish portion gets at most
REPLENISH_BUDGET_S (~5 min), the whole loop at most TOTAL_BUDGET_S;
every slow source honours the deadline and partial results are saved
(state.enc + status.json) instead of dragging to the workflow kill.
No IPs in status.json; log IPs are masked by the workflow sed."""
import base64, gzip, json, os, sys, time
from concurrent.futures import ThreadPoolExecutor
import yaml
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from state_crypto import encrypt_bundle, decrypt_bundle
import jp_seed_dial
from replenish import (BLOCKED_EXITS, replenish, proxycheck, ipapi_batch,
                       fraud_batch, pc_marked)

SEEDS = "rootfs/etc/app/seeds"
os.makedirs(SEEDS, exist_ok=True)
TARGET = 12
RESERVE_TARGET = 10
REPLENISH_BUDGET_S = 300
TOTAL_BUDGET_S = 420
MIHOMO = os.environ.get("MIHOMO", "mihomo")
KEYS = ["name", "type", "server", "port", "proto", "cipher", "auth",
        "ca", "cert", "key"]
META_KEYS = ["_exit_type", "_risk_src", "added_ts", "checked_ts"]

reserve = []  # list of proxy dicts (+ meta), encrypted in state.enc

def load_state():
    if os.path.exists("state.enc"):
        files = decrypt_bundle(open("state.enc", "rb").read())
        open(f"{SEEDS}/jp.yaml", "wb").write(files["jp.yaml"])
        if "seen.json" in files:
            open(f"{SEEDS}/seen.json", "wb").write(files["seen.json"])
        if "reserve.json" in files:
            try:
                data = json.loads(files["reserve.json"])
                reserve[:] = [n for n in data
                              if isinstance(n, dict) and n.get("server")
                              and n.get("cert") and n.get("key")]
            except Exception:
                reserve[:] = []
        print(f"RESULT LOOP state=encrypted-blob reserve={len(reserve)}",
              flush=True)
    else:
        seed = gzip.decompress(base64.b64decode(os.environ["JP_SEED_B64"]))
        open(f"{SEEDS}/jp.yaml", "wb").write(seed)
        if os.environ.get("SEEN_B64"):
            seen = gzip.decompress(base64.b64decode(os.environ["SEEN_B64"]))
            open(f"{SEEDS}/seen.json", "wb").write(seen)
        print("RESULT LOOP state=initial-secret reserve=0", flush=True)

def save_state():
    files = {"jp.yaml": open(f"{SEEDS}/jp.yaml", "rb").read()}
    if os.path.exists(f"{SEEDS}/seen.json"):
        files["seen.json"] = open(f"{SEEDS}/seen.json", "rb").read()
    seen_servers, clean_reserve = set(), []
    for n in reserve:
        if n["server"] in seen_servers:
            continue
        seen_servers.add(n["server"])
        clean_reserve.append({k: n[k] for k in KEYS + META_KEYS if k in n})
    reserve[:] = clean_reserve
    files["reserve.json"] = json.dumps(clean_reserve).encode()
    open("state.enc", "wb").write(encrypt_bundle(files))

def write_pool(nodes):
    """Rename (home label stays strict: only exit type Residential, or
    a prior -home- name when type is unknown) and write jp.yaml."""
    counters = {"home": 0, "node": 0}
    ordered = []
    for p in nodes:
        t = p.get("_exit_type")
        label = "home" if t == "Residential" or (
            t is None and "-home-" in p.get("name", "")) else "node"
        counters[label] += 1
        q = {k: p[k] for k in KEYS if k in p}
        q["name"] = f"JP-{label}-{counters[label]}"
        ordered.append(q)
    with open(f"{SEEDS}/jp.yaml", "w") as f:
        yaml.safe_dump({"proxies": ordered}, f, allow_unicode=True,
                       sort_keys=False, width=100000)
    return ordered

def exit_risk_filter(items, deadline):
    """items: [[node, exit_ip, mbps], ...]. Drop known-bad exits only:
    blocked exit, proxycheck-marked, ip-api proxy=true, fraud>=30.
    Unknown sources keep the node (already-verified seed rule)."""
    exits = [e for _, e, _ in items if e]
    if not exits:
        return items
    with ThreadPoolExecutor(3) as ex:
        f_pc = ex.submit(proxycheck, exits, deadline)
        f_ia = ex.submit(ipapi_batch, exits, deadline)
        f_fr = ex.submit(fraud_batch, exits, deadline)
        pc, ia, fr = f_pc.result(), f_ia.result(), f_fr.result()
    keep, dropped = [], 0
    for n, e, s in items:
        bad = (e in BLOCKED_EXITS or pc_marked(pc.get(e))
               or (ia.get(e) or {}).get("proxy") is True
               or (fr.get(e) is not None and fr[e] >= 30))
        if bad:
            dropped += 1
        else:
            keep.append([n, e, s])
    if dropped:
        print(f"RESULT LOOP exit_risk_dropped={dropped}", flush=True)
    return keep

def dial_many(jobs):
    """jobs: [(index, node)] -> jp_seed_dial results, parallel."""
    if not jobs:
        return []
    with ThreadPoolExecutor(min(24, len(jobs))) as ex:
        return list(ex.map(jp_seed_dial.dial, jobs))

def main():
    t0 = time.time()
    total_deadline = t0 + TOTAL_BUDGET_S
    load_state()
    nodes = (yaml.safe_load(open(f"{SEEDS}/jp.yaml")) or {}).get("proxies") or []
    res = dial_many(list(enumerate(nodes)))
    alive = sum(1 for r in res if r[1])
    dead = len(res) - alive
    blocked_present = any(
        n.get("server") in BLOCKED_EXITS or r[3] in BLOCKED_EXITS
        for n, r in zip(nodes, res))
    print(f"RESULT LOOP alive_before={alive} dead={dead} total={len(res)} "
          f"reserve={len(reserve)}", flush=True)
    if blocked_present:
        print("RESULT LOOP blocked_exit_present=1 force_replenish=1", flush=True)
    force = os.environ.get("FORCE_REPLENISH") == "true"
    if force:
        print("RESULT LOOP force_replenish=1", flush=True)
    trigger = dead >= 2 or blocked_present or force or len(nodes) < TARGET
    reserve_before = len(reserve)
    replenished = False
    pool_after = len(nodes)
    formal = list(nodes)
    topped = screened_added = refilled = 0
    replenish_s = 0

    if trigger:
        r_start = time.time()
        r_deadline = min(r_start + REPLENISH_BUDGET_S, total_deadline - 15)
        keepers = [[n, r[3], r[2]] for n, r in zip(nodes, res)
                   if r[1] and n.get("server") not in BLOCKED_EXITS
                   and r[3] not in BLOCKED_EXITS]
        # Confirm-dial keepers and dial the whole reserve in one wave:
        # a keeper that fails its second dial is dead, a reserve node
        # that fails (or is slow/blocked) leaves the reserve.
        jobs = [(j, n) for j, (n, _, _) in enumerate(keepers)]
        jobs += [(100 + j, n) for j, n in enumerate(reserve)]
        dres = dial_many(jobs)
        k_dres, r_dres = dres[:len(keepers)], dres[len(keepers):]
        confirmed = []
        for (n, _, s), (_, al, s2, e2) in zip(keepers, k_dres):
            if al and e2 not in BLOCKED_EXITS:
                speeds = [x for x in (s, s2) if x is not None]
                confirmed.append([n, e2, max(speeds) if speeds else None])
            else:
                print("RESULT LOOP keeper_confirm_failed=1", flush=True)
        keepers = exit_risk_filter(confirmed, min(r_deadline, time.time() + 75))
        passing = []
        for n, (_, al, s2, e2) in zip(reserve, r_dres):
            if (al and e2 not in BLOCKED_EXITS
                    and n.get("server") not in BLOCKED_EXITS
                    and s2 is not None and s2 >= 0.5):
                passing.append([n, e2, s2])
        passing = exit_risk_filter(passing, min(r_deadline, time.time() + 75))
        passing.sort(key=lambda t: -t[2])
        need = max(TARGET - len(keepers), 0)
        chosen, leftover = passing[:need], passing[need:]
        topped = len(chosen)
        final = [n for n, _, _ in keepers] + [n for n, _, _ in chosen]
        reserve[:] = [n for n, _, _ in leftover]
        new, short = [], 0
        if len(final) < TARGET and time.time() < r_deadline - 20:
            short = TARGET - len(final)
            want = short + max(RESERVE_TARGET - len(reserve), 0)
            exclude = ({n["server"] for n in nodes}
                       | {n["server"] for n in final}
                       | {n["server"] for n in reserve})
            # Retry with the next candidate slice (seen rotates) while
            # the 5-minute replenish budget still has room: one slice
            # often yields fewer clean dials than needed.
            for _attempt in range(3):
                if len(new) >= want or time.time() >= r_deadline - 60:
                    break
                try:
                    more = replenish("JP", want - len(new),
                                     exclude | {n["server"] for n in new},
                                     MIHOMO, deadline=r_deadline)
                except Exception as e:
                    print(f"RESULT LOOP screen_error={type(e).__name__}",
                          flush=True)
                    break
                new.extend(more)
            for n in new:
                n["added_ts"] = int(time.time())
                n["name"] = "JP-reserve"
            screened_added = len(new[:short])
            final.extend(new[:short])
        if len(final) >= 8 or len(nodes) < 8:
            formal = write_pool(final)
            pool_after = len(final)
            reserve.extend(new[short:])
            replenished = True
        else:
            # Never save a pool below the bridge minimum when the old
            # pool was usable: keep the old formal pool, park every
            # verified node in the reserve instead.
            print(f"RESULT LOOP guard=kept-original final={len(final)}",
                  flush=True)
            reserve[:] = [n for n, _, _ in passing] + new
            topped = screened_added = 0
            pool_after = len(nodes)
        replenish_s = round(time.time() - r_start)
        print(f"RESULT LOOP topup topped_from_reserve={topped} "
              f"screened_added={screened_added} pool_after={pool_after} "
              f"reserve={len(reserve)} replenish_s={replenish_s}", flush=True)
        save_state()  # formal pool safe even if reserve refill is cut

    # Background reserve refill: quiet rounds (and spare budget after a
    # fast top-up) pre-screen the reserve back to target. Never blocks
    # the formal pool, which is already saved above.
    if not trigger and reserve and time.time() < total_deadline - 90:
        oldest = sorted(reserve, key=lambda n: n.get("checked_ts")
                        or n.get("added_ts") or 0)[:4]
        dres = dial_many([(200 + j, n) for j, n in enumerate(oldest)])
        dead_servers = set()
        for n, (_, al, _, e2) in zip(oldest, dres):
            if al and e2 not in BLOCKED_EXITS:
                n["checked_ts"] = int(time.time())
            else:
                dead_servers.add(n["server"])
        if dead_servers:
            reserve[:] = [n for n in reserve
                          if n["server"] not in dead_servers]
            print(f"RESULT LOOP reserve_spotcheck_dropped={len(dead_servers)} "
                  f"reserve={len(reserve)}", flush=True)
    if len(reserve) < RESERVE_TARGET and time.time() < total_deadline - 90:
        want = RESERVE_TARGET - len(reserve)
        exclude = ({n["server"] for n in formal}
                   | {n["server"] for n in reserve})
        # Same slice size as formal screening: a 60-IP proxycheck slice
        # yielded 4 candidates / 0 dials on the first live round
        # (2026-12-30 run 94). Retry next slices while budget remains.
        new = []
        for _attempt in range(3):
            if len(new) >= want or time.time() >= total_deadline - 100:
                break
            try:
                more = replenish("JP", want - len(new),
                                 exclude | {n["server"] for n in new},
                                 MIHOMO, deadline=total_deadline - 10)
            except Exception as e:
                print(f"RESULT LOOP reserve_refill_error={type(e).__name__}",
                      flush=True)
                break
            new.extend(more)
        for n in new:
            n["added_ts"] = int(time.time())
            n["name"] = "JP-reserve"
        reserve.extend(new)
        refilled = len(new)
        print(f"RESULT LOOP reserve_refill added={refilled} "
              f"reserve={len(reserve)}", flush=True)

    save_state()
    status = {"ts": int(time.time()), "alive_before": alive, "dead": dead,
              "total": len(res), "replenished": replenished,
              "pool_after": pool_after, "threshold_dead": 2,
              "blocked_removed": blocked_present,
              "reserve_count": len(reserve),
              "reserve_target": RESERVE_TARGET,
              "reserve_before": reserve_before,
              "topped_from_reserve": topped,
              "screened_added": screened_added,
              "reserve_refilled": refilled,
              "replenish_s": replenish_s,
              "total_s": round(time.time() - t0),
              "run_id": os.environ.get("GITHUB_RUN_ID", "")}
    json.dump(status, open("status.json", "w"), indent=1)
    print(f"RESULT LOOP done pool_after={pool_after} "
          f"replenished={replenished} reserve_count={len(reserve)} "
          f"topped_from_reserve={topped} reserve_refilled={refilled} "
          f"total_s={status['total_s']}", flush=True)
    sys.stdout.flush()
    # Capped dial/screen waves may leave stray threads; state and
    # status are already on disk, so exit hard instead of joining them.
    os._exit(0)

if __name__ == "__main__":
    main()
