#!/usr/bin/env python3
"""US home screen FAST version, chen 2026-12-29 16:46 criteria +
16:49 speed-up: proxycheck prefilter FIRST (entry IP proxy=no,
risk=0, type=Residential), dial ONLY prefiltered candidates, high
concurrency, short dial timeout. Qualified = dialed exit also
proxycheck proxy=no/risk=0/type=Residential (home+clean, FlClash
risk DB not checkable so proxycheck no-risk is the clean proxy,
known FlClash-flagged exits excluded) AND measured speed >=10 Mbps.
NO fraud, NO Business/hosting, NO re-dial stability, NO three-source,
no other thresholds. Note entry-IP prefilter can miss a node whose
entry is marked but exit is Residential; chen chose speed over that.
Writes qualified only to seeds/us.yaml fastest first; zero = empty
pool, never pads. JP pool/seen untouched."""
import json, os, re, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
import yaml
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from replenish import (get, POOL, fetch_node, clean_pc,
                       official_entries, BLOCKED_EXITS, IPIFY_IP, SPEED_IP)

MIHOMO = os.environ.get("MIHOMO", "mihomo")
SEED = os.environ.get("US_SEED", "rootfs/etc/app/seeds/us.yaml")
MIN_MBPS = 10.0

def proxycheck_fast(ips):
    """Concurrent proxycheck batches of 10."""
    chunks = [ips[i:i+10] for i in range(0, len(ips), 10)]
    def one(chunk):
        try:
            j = json.loads(get(
                f"https://proxycheck.io/v2/{','.join(chunk)}?vpn=1&risk=1", 25))
            return {ip: j[ip] for ip in chunk if ip in j}
        except Exception as e:
            print("proxycheck fail", e, flush=True)
            return {}
    out = {}
    with ThreadPoolExecutor(6) as ex:
        for d in ex.map(one, chunks):
            out.update(d)
    return out

def start_tunnel(i, node):
    port = 21000 + i
    proxy = dict(node, name=f"dial-{i}")
    conf = {"mixed-port": port, "mode": "global", "log-level": "warning",
            "ipv6": False,
            "dns": {"enable": True, "ipv6": False,
                    "nameserver": ["1.1.1.1", "8.8.8.8"]},
            "proxies": [proxy],
            "proxy-groups": [{"name": "GLOBAL", "type": "select",
                              "proxies": [proxy["name"]]}]}
    tmp = tempfile.mkdtemp(prefix=f"us10-{i}-")
    cfg = os.path.join(tmp, "c.yaml")
    with open(cfg, "w") as f:
        yaml.safe_dump(conf, f)
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    logf = open(os.path.join(tmp, "mihomo.log"), "w")
    p = subprocess.Popen([MIHOMO, "-f", cfg, "-d", tmp], stdout=logf,
                         stderr=subprocess.STDOUT, env=env)
    return p, port, env, logf

def stop_tunnel(p, logf):
    p.terminate()
    try:
        p.wait(timeout=3)
    except Exception:
        p.kill()
    logf.close()

def dial_and_speed(args):
    """One tunnel: exit IP + 3MB speed, short timeouts."""
    i, node = args
    p, port, env, logf = start_tunnel(i, node)
    exit_ip, mbps = None, None
    try:
        time.sleep(1.5)
        for _ in range(2):
            r = subprocess.run(
                ["curl", "-s", "-m", "6", "-x", f"socks5://127.0.0.1:{port}",
                 "--resolve", f"api.ipify.org:443:{IPIFY_IP}",
                 "https://api.ipify.org"],
                capture_output=True, text=True, env=env)
            if r.returncode == 0 and re.fullmatch(r"\d+\.\d+\.\d+\.\d+",
                                                  r.stdout.strip()):
                exit_ip = r.stdout.strip()
                break
            time.sleep(0.5)
        if exit_ip:
            r = subprocess.run(
                ["curl", "-s", "-m", "12", "-o", "/dev/null", "-w",
                 "%{speed_download} %{size_download}",
                 "-x", f"socks5://127.0.0.1:{port}",
                 "--resolve", f"speed.cloudflare.com:443:{SPEED_IP}",
                 "https://speed.cloudflare.com/__down?bytes=3000000"],
                capture_output=True, text=True, env=env)
            try:
                spd, size = r.stdout.split()
                if float(size) >= 500000:
                    mbps = round(float(spd) * 8 / 1e6, 1)
            except Exception:
                pass
    finally:
        stop_tunnel(p, logf)
    print("DIAL", node["server"], node["port"], node["proto"],
          "exit", exit_ip, "mbps", mbps, flush=True)
    return node, exit_ip, mbps

def main():
    t0 = time.time()
    d = json.loads(get(POOL, 60))
    rank = {"official": -1, "verified": 0, "unknown": 1, "failed": 2, None: 3}
    by = {}
    for x in d["servers"]:
        if x.get("country_code") != "US" or not x.get("config"):
            continue
        st = (x.get("vpn_probe") or {}).get("status")
        if x["ip"] not in by or rank.get(st, 3) < rank.get(
                (by[x["ip"]].get("vpn_probe") or {}).get("status"), 3):
            by[x["ip"]] = x
    off = official_entries("US", set())
    entries = list(by.values()) + off
    cand_ips = sorted({x["ip"] for x in entries})
    print("RESULT US10 candidates mirror_ip", len(by), "official", len(off),
          "union_ip", len(cand_ips), flush=True)
    # Prefilter FIRST: entry IP home-clean only.
    pc = proxycheck_fast(cand_ips)
    print("RESULT US10 proxycheck_answered", len(pc), "/", len(cand_ips),
          flush=True)
    type_counts = {}
    for ip in cand_ips:
        t = (pc.get(ip) or {}).get("type") or "unknown"
        type_counts[t] = type_counts.get(t, 0) + 1
    print("RESULT US10 entry_types", type_counts, flush=True)
    home_ips = {ip for ip in cand_ips
                if clean_pc(pc.get(ip))
                and (pc.get(ip) or {}).get("type") == "Residential"}
    cand_entries = [x for x in entries if x["ip"] in home_ips]
    print("RESULT US10 home_clean_prefilter_ip", len(home_ips),
          "entries", len(cand_entries), flush=True)
    with ThreadPoolExecutor(16) as ex:
        fetched = [n for n in ex.map(fetch_node, cand_entries) if n]
    seen, nodes = set(), []
    for n in fetched:
        k = (n["server"], n["port"], n["proto"])
        if k not in seen:
            seen.add(k)
            nodes.append(n)
    print("RESULT US10 nodes_to_dial", len(nodes), flush=True)
    # High concurrency dial+speed; candidate count is small now.
    with ThreadPoolExecutor(30) as ex:
        res = list(ex.map(dial_and_speed, list(enumerate(nodes))))
    ok = [(n, e, s) for n, e, s in res if e]
    print("RESULT US10 dial_ok", len(ok), "/", len(res), flush=True)
    exits = sorted({e for _, e, _ in ok})
    # Reuse prefilter results for exits already checked (proxycheck
    # free quota ~100/day/IP: run #2 prefilter used it up and exit
    # recheck returned nothing). Only query exits not already known.
    epc = {e: pc[e] for e in exits if e in pc}
    unknown_exits = [e for e in exits if e not in pc]
    if unknown_exits:
        epc.update(proxycheck_fast(unknown_exits))
    print("RESULT US10 exit_proxycheck_answered", len(epc), "/", len(exits),
          "reused", len(exits) - len(unknown_exits), flush=True)
    home = []
    for n, e, s in ok:
        pce = epc.get(e) or {}
        print("EXITCHECK US", n["server"], n["port"], n["proto"],
              "exit", e, "pc_proxy", pce.get("proxy"),
              "pc_risk", pce.get("risk"), "pc_type", pce.get("type"),
              "mbps", s, flush=True)
        if e in BLOCKED_EXITS:
            continue
        if clean_pc(epc.get(e)) and pce.get("type") == "Residential":
            home.append((n, e, s))
    seen2, home_dedup = set(), []
    for n, e, s in sorted(home, key=lambda t: -(t[2] or 0)):
        if n["server"] not in seen2:
            seen2.add(n["server"])
            home_dedup.append((n, e, s))
    print("RESULT US10 home_clean_exit", len(home),
          "unique_server", len(home_dedup), flush=True)
    qualified = [(s, n, e) for n, e, s in home_dedup
                 if s is not None and s >= MIN_MBPS]
    qualified.sort(key=lambda t: -t[0])
    print("RESULT US10 qualified_ge10", len(qualified), flush=True)
    ordered = []
    for i, (mbps, n, e) in enumerate(qualified, 1):
        p = dict(n, name=f"US-home-{i}")
        ordered.append({k: p[k] for k in
                        ["name", "type", "server", "port", "proto",
                         "cipher", "auth", "ca", "cert", "key"] if k in p})
        print("PASS US", n["server"], n["port"], n["proto"],
              "exit", e, "mbps", mbps, flush=True)
    os.makedirs(os.path.dirname(SEED), exist_ok=True)
    with open(SEED, "w") as f:
        yaml.safe_dump({"proxies": ordered}, f, allow_unicode=True,
                       sort_keys=False, width=100000)
    print("RESULT US10 pool_now", len(ordered),
          "candidates_ip", len(cand_ips),
          "prefilter_home_clean_ip", len(home_ips),
          "dialed", len(nodes), "dial_ok", len(ok),
          "home_clean_exit", len(home_dedup),
          "ge10", len(qualified),
          "elapsed_s", round(time.time() - t0), flush=True)

if __name__ == "__main__":
    main()
