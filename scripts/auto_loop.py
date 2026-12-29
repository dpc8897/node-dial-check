#!/usr/bin/env python3
"""Auto closed loop (public repo): dial JP seeds, if >=2 dead run
replenish to 12, encrypt seed+seen bundle to state.enc, write status.json
(no IPs). Private repo pulls state.enc and decrypts into its seed."""
import base64, gzip, json, os, sys, time
from concurrent.futures import ThreadPoolExecutor
import yaml
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from state_crypto import encrypt_bundle, decrypt_bundle
import jp_seed_dial

SEEDS = "rootfs/etc/app/seeds"
os.makedirs(SEEDS, exist_ok=True)

def load_state():
    if os.path.exists("state.enc"):
        files = decrypt_bundle(open("state.enc", "rb").read())
        open(f"{SEEDS}/jp.yaml", "wb").write(files["jp.yaml"])
        if "seen.json" in files:
            open(f"{SEEDS}/seen.json", "wb").write(files["seen.json"])
        print("RESULT LOOP state=encrypted-blob", flush=True)
    else:
        seed = gzip.decompress(base64.b64decode(os.environ["JP_SEED_B64"]))
        open(f"{SEEDS}/jp.yaml", "wb").write(seed)
        if os.environ.get("SEEN_B64"):
            seen = gzip.decompress(base64.b64decode(os.environ["SEEN_B64"]))
            open(f"{SEEDS}/seen.json", "wb").write(seen)
        print("RESULT LOOP state=initial-secret", flush=True)

def save_state():
    files = {"jp.yaml": open(f"{SEEDS}/jp.yaml", "rb").read()}
    if os.path.exists(f"{SEEDS}/seen.json"):
        files["seen.json"] = open(f"{SEEDS}/seen.json", "rb").read()
    open("state.enc", "wb").write(encrypt_bundle(files))

def main():
    load_state()
    nodes = (yaml.safe_load(open(f"{SEEDS}/jp.yaml")) or {}).get("proxies") or []
    with ThreadPoolExecutor(12) as ex:
        res = list(ex.map(jp_seed_dial.dial, list(enumerate(nodes))))
    alive = sum(1 for r in res if r[1])
    print(f"RESULT LOOP alive_before={alive} dead={len(res)-alive} "
          f"total={len(res)}", flush=True)
    replenished = False
    pool_after = len(nodes)
    from replenish import BLOCKED_EXITS
    blocked_present = any(n.get("server") in BLOCKED_EXITS for n in nodes)
    if blocked_present:
        print("RESULT LOOP blocked_exit_present=1 force_replenish=1", flush=True)
    force = os.environ.get("FORCE_REPLENISH") == "true"
    if force:
        print("RESULT LOOP force_replenish=1", flush=True)
    if len(res) - alive >= 2 or blocked_present or force:  # dead>=2, FlClash-flagged exit, or manual force (pool<12)
        orig_seed = open(f"{SEEDS}/jp.yaml","rb").read()
        orig_seen = open(f"{SEEDS}/seen.json","rb").read() if os.path.exists(f"{SEEDS}/seen.json") else None
        from replenish_both import process
        for _ in range(4):
            pool_after = process("JP", 12)
            print(f"RESULT LOOP replenish_round pool={pool_after}", flush=True)
            if pool_after >= 12:
                break
        if pool_after < alive and not blocked_present:
            # Never shrink below currently-alive count (unless removing a
            # FlClash-flagged exit, which must go even if pool shrinks)
            open(f"{SEEDS}/jp.yaml","wb").write(orig_seed)
            if orig_seen: open(f"{SEEDS}/seen.json","wb").write(orig_seen)
            pool_after = len(nodes)
            print("RESULT LOOP guard=kept-original", flush=True)
        else:
            replenished = True
    save_state()
    status = {"ts": int(time.time()), "alive_before": alive,
              "dead": len(res) - alive, "total": len(res),
              "replenished": replenished, "pool_after": pool_after, "threshold_dead": 2, "blocked_removed": blocked_present,
              "run_id": os.environ.get("GITHUB_RUN_ID", "")}
    json.dump(status, open("status.json", "w"), indent=1)
    print(f"RESULT LOOP done pool_after={pool_after} "
          f"replenished={replenished}", flush=True)

if __name__ == "__main__":
    main()
