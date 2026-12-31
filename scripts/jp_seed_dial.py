#!/usr/bin/env python3
"""Read-only liveness dial of JP seed nodes (chen 2026-12-29).
Dials each proxy in seeds/jp.yaml once via mihomo, checks exit IP
and 3MB download speed. Writes nothing, changes no pool."""
import os, re, subprocess, tempfile, time
from concurrent.futures import ThreadPoolExecutor
import yaml

MIHOMO = os.environ.get("MIHOMO", "mihomo")
SEED = os.environ.get("JP_SEED", "rootfs/etc/app/seeds/jp.yaml")
IPIFY_IP = "104.26.12.205"
SPEED_IP = "162.159.140.220"

def dial(args):
    i, node = args
    name = node.get("name", f"jp-{i}")
    port = 22000 + i
    proxy = dict(node, name=f"dial-{i}")
    conf = {"mixed-port": port, "mode": "global", "log-level": "warning",
            "ipv6": False,
            "dns": {"enable": True, "ipv6": False,
                    "nameserver": ["1.1.1.1", "8.8.8.8"]},
            "proxies": [proxy],
            "proxy-groups": [{"name": "GLOBAL", "type": "select",
                              "proxies": [proxy["name"]]}]}
    tmp = tempfile.mkdtemp(prefix=f"jpseed-{i}-")
    cfg = os.path.join(tmp, "c.yaml")
    with open(cfg, "w") as f:
        yaml.safe_dump(conf, f)
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    logf = open(os.path.join(tmp, "mihomo.log"), "w")
    p = subprocess.Popen([MIHOMO, "-f", cfg, "-d", tmp], stdout=logf,
                         stderr=subprocess.STDOUT, env=env)
    exit_ip, mbps, latency_ms = None, None, None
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
            # Latency: 3x generate_204 through the tunnel, median ms.
            # This is Actions->node->gstatic, a relative ranking signal
            # for in-use responsiveness, not chen's absolute ping.
            samples = []
            for _ in range(3):
                r = subprocess.run(
                    ["curl", "-s", "-m", "5", "-o", "/dev/null", "-w",
                     "%{time_total} %{http_code}",
                     "-x", f"socks5://127.0.0.1:{port}",
                     "http://www.gstatic.com/generate_204"],
                    capture_output=True, text=True, env=env)
                try:
                    t, code = r.stdout.split()
                    if code in ("204", "200"):
                        samples.append(float(t) * 1000)
                except Exception:
                    pass
            if samples:
                samples.sort()
                latency_ms = round(samples[len(samples) // 2])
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
        p.terminate()
        try:
            p.wait(timeout=3)
        except Exception:
            p.kill()
        logf.close()
    print(f"RESULT JPSEED name={name} alive={1 if exit_ip else 0} "
          f"mbps={mbps} latency_ms={latency_ms}", flush=True)
    return name, bool(exit_ip), mbps, exit_ip, latency_ms

def main():
    t0 = time.time()
    with open(SEED) as f:
        nodes = (yaml.safe_load(f) or {}).get("proxies") or []
    print(f"RESULT JPSEED total={len(nodes)}", flush=True)
    with ThreadPoolExecutor(12) as ex:
        res = list(ex.map(dial, list(enumerate(nodes))))
    alive = [r for r in res if r[1]]
    print(f"RESULT JPSEED alive={len(alive)} dead={len(res)-len(alive)} "
          f"total={len(res)} elapsed_s={round(time.time()-t0)}", flush=True)
    for name, ok, mbps, _exit, lat in res:
        print(f"RESULT JPSEED_NODE name={name} alive={1 if ok else 0} "
              f"mbps={mbps} latency_ms={lat}", flush=True)

if __name__ == "__main__":
    main()
