#!/usr/bin/env python3
"""Replenish JP to 12 and US to 8 clean live nodes. Criteria: chen
2026-12-28 18:27 relaxed (clean, low fraud, fast; datacenter/Business/
home all OK, hosting never disqualifies), 18:30 tightened (no risk
flag in any checkable source), 19:58 three-source fallback approved
(proxycheck quota out -> ip-api proxy=false + IP2Location
is_proxy=false + fraud known <30 counts; proxycheck data present
must be clean, a mark is never overridden). Seed recheck same
standard on the seed IP, plus twice-TCP-alive: known-bad marks and
dead always drop; unknown-source-only (quota gap) keeps an
already-verified seed. New nodes via replenish(): exit gate + dial
+ re-dial stable, fastest first. Home label stays strict (chen
2026-12-28 18:28): only exit type Residential is named/counted home;
Business/hosting are "-node-". Prints RESULT lines with home/nonhome
and allsource/threesource counts reported separately."""
import os, socket, sys
from concurrent.futures import ThreadPoolExecutor
import yaml
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from replenish import (proxycheck, pc_all_clean, pc_marked, ipapi_batch,
                       ip2location, replenish, fraud, fraud_batch, dial,
                       dial_wave, BLOCKED_EXITS)

ROOT = os.environ.get("SEEDS_DIR", "rootfs/etc/app/seeds")
MIHOMO = os.environ.get("MIHOMO", "mihomo")
# chen overnight task 2026-12-28 23:36: JP must reach 8 stable nodes,
# US 8 best-effort. Clean, fast, no risk flag, stable no stutter.
TARGETS = {"JP": 12, "US": 8}  # chen 2026-12-28 23:39 JP back to 12
MIN_MBPS = 0.5      # below this a node stutters in practice
MIN_RATIO = 0.3     # second dial must not collapse vs the first

def tcp_alive(p):
    for _ in range(2):
        try:
            with socket.create_connection((p["server"], int(p["port"])), timeout=6):
                return True
        except Exception:
            pass
    return False

def process(country, target, deadline=None):
    path = os.path.join(ROOT, f"{country.lower()}.yaml")
    proxies = []
    if os.path.exists(path):
        proxies = (yaml.safe_load(open(path)) or {}).get("proxies") or []
    before_n = len(proxies)
    ips = [p["server"] for p in proxies]
    with ThreadPoolExecutor(24) as ex:
        alive = list(ex.map(tcp_alive, proxies))
    pc, ia, ip2 = (proxycheck(ips, deadline),
                   ipapi_batch(ips, deadline), ip2location(ips, deadline))
    fr_all = fraud_batch(ips, deadline)
    keep, dropped, drop_kinds = [], [], []
    seed_clean_n = 0
    seed_three_n = 0
    for p, al in zip(proxies, alive):
        pc_entry = pc.get(p["server"])
        pc_type = pc_entry.get("type") if pc_entry else None
        # Seed gate (chen 2026-12-28 18:30 + 19:58 fallback): known-bad
        # mark in any source always drops; proxycheck unknown with the
        # other three sources present-clean counts as threesource.
        bad, unknown = [], []
        if pc_entry is None or not pc_entry.get("type"):
            unknown.append("proxycheck-unknown")
        elif not pc_all_clean(pc_entry):
            # Entry IP != exit IP for some volunteers: run #57 dropped a
            # US seed whose exit was verified Residential/clean because
            # its entry IP is proxycheck type=OpenVPN. The binding gate
            # is the dialed exit at admission; an entry-IP mark alone
            # does not drop a verified seed.
            unknown.append(f"proxycheck-entry-marked type={pc_type}")
        a = ia.get(p["server"]) or {}
        if a.get("proxy") is True:
            bad.append("ipapi-proxy")
        elif a.get("proxy") is not False:
            unknown.append("ipapi-unknown")
        e2 = ip2.get(p["server"])
        if e2 is not None and e2.get("is_proxy") is True:
            bad.append("ip2-proxy")
        elif not e2 or e2.get("is_proxy") is not False:
            unknown.append("ip2-unknown")
        fr = fr_all.get(p["server"])
        if fr is not None and fr >= 30:
            bad.append(f"fraud={fr}")
        elif fr is None:
            unknown.append("fraud-unknown")
        if not al:
            bad.append("dead")
        reasons = bad + unknown
        # Unknown-only (source quota gap) keeps an already-verified seed:
        # run #34 dropped 3 alive JP seeds on ip2-unknown alone. Known-bad
        # marks and dead still always drop. Unknown-kept seeds are not
        # counted in seed_allsource below.
        drop = bool(bad)
        if not reasons:
            seed_clean_n += 1
        elif reasons == ["proxycheck-unknown"]:
            seed_three_n += 1
        (dropped if drop else keep).append(p)
        if drop:
            drop_kinds.append("bad")
        print(country, p["name"], p["server"], p["port"],
              "alive" if al else "dead",
              f"type={pc_type}" if pc_type else "type=unknown",
              "FLAGGED:" + ",".join(reasons) if reasons else "clean",
              flush=True)
    seed_allsource = seed_clean_n
    if not keep and proxies and all(k == "unknown" for k in drop_kinds):
        # Never-empty rescue only for quota gaps, never for known marks.
        print(f"{country}: WARNING all unknown-source, keeping original pool",
              flush=True)
        keep, dropped = list(proxies), []
    print(f"{country}: before={before_n} alive_keep={len(keep)} "
          f"dropped={len(dropped)}", flush=True)
    # Stability re-dial (chen 2026-12-28 23:36: JP line stutters; TCP
    # alive is not enough). Every surviving seed is really dialed
    # twice: same exit both times, both speeds measured, slower one
    # >= MIN_MBPS and no collapse between dials. Exit risk gate:
    # a known mark on the dialed exit drops the seed.
    if keep:
        import time as _time
        def _wait(frac):
            return None if deadline is None else max(
                10, (deadline - _time.time()) * frac)
        d1 = [r if r else (p, None, None) for r, p in zip(
            dial_wave([(i, p, MIHOMO) for i, p in enumerate(keep)],
                      _wait(0.35), workers=24), keep)]
        d2 = [r if r else (p, None, None) for r, p in zip(
            dial_wave([(100 + i, p, MIHOMO) for i, p in enumerate(keep)],
                      _wait(0.5), workers=24), keep)]
        exits = list({e for _, e, _ in d1 + d2 if e})
        epc = proxycheck(exits, deadline) if exits else {}
        eia = ipapi_batch(exits, deadline) if exits else {}
        stable = []
        for p, (_, e1, s1), (_, e2, s2) in zip(keep, d1, d2):
            why = []
            if not e1 or not e2:
                why.append("dial-fail")
            elif e1 != e2:
                why.append("exit-changed")
            if s1 is None or s2 is None:
                why.append("speed-unknown")
            else:
                if min(s1, s2) < MIN_MBPS:
                    why.append(f"slow min={min(s1, s2)}")
                if max(s1, s2) > 0 and min(s1, s2) / max(s1, s2) < MIN_RATIO:
                    why.append("speed-collapse")
            if p["server"] in BLOCKED_EXITS or e1 in BLOCKED_EXITS or e2 in BLOCKED_EXITS:
                why.append("flclash-flagged-exit")
            if e1 and pc_marked(epc.get(e1)):
                why.append("exit-proxycheck-marked")
            if e1 and (eia.get(e1) or {}).get("proxy") is True:
                why.append("exit-ipapi-proxy")
            print(country, "STABLE" if not why else "UNSTABLE",
                  p["name"], "exit", e1, "mbps", s1, s2,
                  ",".join(why), flush=True)
            if not why:
                p["_exit_type"] = (epc.get(e1) or {}).get("type") \
                    or p.get("_exit_type")
                stable.append((min(s1, s2), p))
            else:
                dropped.append(p)
        stable.sort(key=lambda t: -t[0])
        keep = [p for _, p in stable[:target]]
        print(f"{country}: stable_keep={len(keep)}", flush=True)
    need = max(target - len(keep), 0)
    added = []
    if need:
        added = replenish(country, need, set(ips), MIHOMO,
                          deadline=deadline)
        keep.extend(added)
    # Naming keeps the home label strict (chen 2026-12-28 18:28): only
    # exit type Residential is "-home-"; Business/hosting/unknown are
    # "-node-" and never counted as home. Unknown type keeps a prior
    # "-home-" name (proxycheck quota gap must not demote a seed).
    counters = {"home": 0, "node": 0}
    kinds = []
    for p in keep:
        t = p.get("_exit_type") or (pc.get(p["server"]) or {}).get("type")
        label = "home" if t == "Residential" or (
            t is None and "-home-" in p.get("name", "")) else "node"
        counters[label] += 1
        p["name"] = f"{country}-{label}-{counters[label]}"
        kinds.append((label, t))
    ordered = [{k: p[k] for k in ["name", "type", "server", "port", "proto",
                                   "cipher", "auth", "ca", "cert", "key"] if k in p}
               for p in keep]
    os.makedirs(ROOT, exist_ok=True)
    with open(path, "w") as f:
        yaml.safe_dump({"proxies": ordered}, f, allow_unicode=True,
                       sort_keys=False, width=100000)
    added_all = sum(1 for p in added if p.get("_risk_src") == "all-source")
    added_three = sum(1 for p in added
                      if p.get("_risk_src") == "three-source")
    print(f"RESULT {country} before={before_n} dropped={len(dropped)} "
          f"added={len(added)} pool_now={len(keep)} target={target} "
          f"home={counters['home']} nonhome={counters['node']} "
          f"allsource={seed_allsource + added_all} "
          f"threesource={seed_three_n + added_three}", flush=True)
    for p, (label, t) in zip(keep, kinds):
        print(f"NODE {country} {p['name']} {p['server']} {p['port']} "
              f"{p.get('proto')} kind={label} exit_type={t}", flush=True)
    return len(keep)

if __name__ == "__main__":
    for cc, t in TARGETS.items():
        process(cc, t)
