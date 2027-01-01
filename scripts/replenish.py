#!/usr/bin/env python3
"""Replenish clean VPN Gate nodes. Criteria (chen 2026-12-28 18:27
relaxed, 18:30 tightened, 19:58 three-source fallback approved):
clean, low fraud, fast; datacenter/Business/home all OK (hosting
never disqualifies), no risk flag in any checkable source. Fast
first (advertised speed, then measured mbps). Exit gate: when
proxycheck answers it must be proxy=no, risk=0, non-protocol type
(OpenVPN/Shadowsocks etc. fail) and a mark is never overridden;
when proxycheck has no data (free quota exhausted), three-source
clean counts instead: ip-api proxy=false (hosting may be true),
IP2Location is_proxy=false, Scamalytics fraud known and <30, every
one present and clean. all-source (proxycheck checked) and
three-source (proxycheck unchecked) are counted separately, never
mixed. Stable (dial, then re-dial once; both must pass). Returns
proxy dicts, fastest first."""
import base64, csv, io, json, os, re, subprocess, sys, tempfile, time, urllib.request
from concurrent.futures import ThreadPoolExecutor

POOL = "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/pool/servers.json"
RAW = "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/"
OFFICIAL = ("https://www.vpngate.net/api/iphone/", "http://www.vpngate.net/api/iphone/")

def get(url, timeout=40, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers=headers or {"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")

# Deadline plumbing (2026-12-30 reserve-pool rework): every slow source
# takes an optional absolute deadline; timeouts shrink to the remaining
# budget and loops bail out with partial results instead of dragging a
# round to the 30-minute workflow kill. deadline=None = old behaviour.
def _remaining(deadline):
    return None if deadline is None else deadline - time.time()

def _cap(deadline, default):
    r = _remaining(deadline)
    return default if r is None else max(1, min(default, r))

def _expired(deadline, margin=0):
    r = _remaining(deadline)
    return r is not None and r <= margin

def ipapi_batch(ips, deadline=None):
    """Batch ip-api, probe chunk first: when ip-api is timing out
    (2026-12-30 run 95: 12 chunks x 3 retries burned 298s, 0
    candidates) fail fast with {} instead of serially retrying every
    chunk. Healthy path: probe + remaining chunks 4-parallel."""
    chunks = [ips[i:i+100] for i in range(0, len(ips), 100)]
    if not chunks:
        return {}
    def one(chunk, attempts):
        payload = json.dumps([{"query": ip, "fields": "status,countryCode,city,isp,org,as,hosting,proxy,query"} for ip in chunk]).encode()
        for attempt in range(attempts):
            if _expired(deadline, 3):
                return None
            try:
                return {a["query"]: a for a in json.loads(
                    get("http://ip-api.com/batch", _cap(deadline, 8),
                        payload, {"Content-Type": "application/json"}))
                    if a.get("status") == "success"}
            except Exception as e:
                print("ipapi fail", attempt, e, flush=True)
                if attempt + 1 < attempts and not _expired(deadline, 6):
                    time.sleep(2)
        return None
    first = one(chunks[0], 2)
    if first is None:
        print("ipapi down, fail-fast partial 0", flush=True)
        return {}
    out = dict(first)
    if len(chunks) > 1:
        with ThreadPoolExecutor(min(4, len(chunks) - 1)) as ex:
            for r in ex.map(lambda c: one(c, 2), chunks[1:]):
                if r:
                    out.update(r)
    return out

def proxycheck(ips, deadline=None):
    """Probe chunk first (fail-fast to {} so the three-source fallback
    engages), remaining chunks 3-parallel."""
    chunks = [ips[i:i+10] for i in range(0, len(ips), 10)]
    if not chunks:
        return {}
    def one(chunk):
        if _expired(deadline, 3):
            return None
        try:
            j = json.loads(get(
                f"https://proxycheck.io/v2/{','.join(chunk)}?vpn=1&risk=1",
                _cap(deadline, 20)))
            return {ip: j[ip] for ip in chunk if ip in j}
        except Exception as e:
            print("proxycheck fail", e, flush=True)
            return None
    first = one(chunks[0])
    if first is None:
        print("proxycheck down/quota, fail-fast partial 0", flush=True)
        return {}
    out = dict(first)
    if len(chunks) > 1:
        with ThreadPoolExecutor(min(3, len(chunks) - 1)) as ex:
            for r in ex.map(one, chunks[1:]):
                if r:
                    out.update(r)
    return out

PROTOCOL_TYPES = {"openvpn", "shadowsocks", "vpn", "proxy", "tor",
                  "socks", "socks4", "socks5", "http", "https"}

def clean_pc(v):
    return bool(v) and v.get("proxy") == "no" and (v.get("risk") or 0) == 0

def pc_all_clean(v):
    """proxycheck leg of the all-source gate: present, proxy=no, risk=0,
    and a known non-protocol connection type."""
    return (clean_pc(v) and bool(v.get("type"))
            and str(v["type"]).lower() not in PROTOCOL_TYPES)

def fraud(ip, deadline=None):
    for attempt in range(3 if deadline is None else 2):
        if _expired(deadline, 2):
            return None
        try:
            h = get(f"https://scamalytics.com/ip/{ip}", _cap(deadline, 15))
            m = re.search(r"Fraud Score:\s*(\d+)", h)
            if m:
                return int(m.group(1))
        except Exception:
            pass
        if not _expired(deadline, 4):
            time.sleep(2)
    return None

def fraud_batch(ips, deadline=None):
    """Parallel fraud lookups (was serial: one slow exit could burn
    3x20s, dozens of exits burned the whole round)."""
    ips = list(dict.fromkeys(ips))
    if not ips:
        return {}
    with ThreadPoolExecutor(min(16, len(ips))) as ex:
        vals = list(ex.map(lambda ip: fraud(ip, deadline), ips))
    return dict(zip(ips, vals))

def ip2location(ips, deadline=None):
    """Free no-key IP2Location (1000/day/IP, verified 2026-12-28):
    returns {ip: entry} with is_proxy flag. Empty on failure."""
    def one(ip):
        try:
            j = json.loads(get(f"https://api.ip2location.io/?ip={ip}", _cap(deadline, 10)))
            return ip, j if "is_proxy" in j else None
        except Exception:
            return ip, None
    out = {}
    ips = list(dict.fromkeys(ips))
    for attempt in range(3 if deadline is None else 2):
        todo = [ip for ip in ips if ip not in out]
        if not todo or _expired(deadline, 3):
            break
        if attempt:
            time.sleep(min(5 * attempt, _cap(deadline, 5 * attempt)))
        with ThreadPoolExecutor(8) as ex:
            for ip, j in ex.map(one, todo):
                if j:
                    out[ip] = j
    return out

def pc_marked(v):
    """proxycheck answered AND flags the IP: proxy!=no, risk>0, or a
    protocol type. A mark is never overridden by other sources."""
    if not v:
        return False
    if v.get("proxy") not in (None, "no") or (v.get("risk") or 0) != 0:
        return True
    t = v.get("type")
    return bool(t) and str(t).lower() in PROTOCOL_TYPES

def risk_clean(ip, ia_entry, pc_entry, fraud_val, ip2_entry=None):
    """Risk gate (chen 2026-12-28 18:30 all-source, 19:58 fallback):
    proxycheck data present must be clean (proxy=no/risk=0/non-protocol
    type), a mark never overridden; proxycheck no data (quota out)
    falls back to three-source clean. Either way ip-api proxy=false,
    IP2Location is_proxy=false and fraud known <30 must all be present
    and clean. Returns (clean, source): source is "all-source" when
    proxycheck checked clean, "three-source" when it had no data."""
    if fraud_val is None or fraud_val >= 30:
        return False, "fraud-unknown-or-high"
    if pc_marked(pc_entry):
        return False, "proxycheck-marked"
    a = ia_entry or {}
    if a.get("proxy") is not False:
        # ip-api outage (2026-12-30 runs 136/137: every batch timed
        # out, screened=0): the ip-api leg may be substituted ONLY
        # when proxycheck answered fully clean (proxy=no, risk=0,
        # non-protocol type); fraud<30 and IP2Location clean below
        # still required, and exit country is then checked via
        # IP2Location. ip-api marking proxy=true never substitutes.
        if not (a.get("proxy") is None and pc_all_clean(pc_entry)):
            return False, "ipapi-proxy-or-unknown"
    if not ip2_entry or ip2_entry.get("is_proxy") is not False:
        return False, "ip2proxy-or-unknown"
    if pc_all_clean(pc_entry):
        return True, "all-source"
    return True, "three-source"

def block(cfg, tag):
    a, b = cfg.find(f"<{tag}>"), cfg.find(f"</{tag}>")
    return cfg[a+len(tag)+2:b].strip() if a >= 0 and b > a else ""

def _doh(name, fallback):
    """Resolve test hosts OUTSIDE the tunnel (local scripts do this too):
    DNS through a fresh OpenVPN tunnel often fails, which made every
    Actions dial look dead even when the tunnel was up."""
    try:
        j = json.loads(get(f"https://cloudflare-dns.com/dns-query?name={name}&type=A",
                           10, headers={"accept": "application/dns-json",
                                        "User-Agent": "Mozilla/5.0"}))
        a = [r["data"] for r in j.get("Answer", []) if r.get("type") == 1]
        return a[0] if a else fallback
    except Exception:
        return fallback

IPIFY_IP = _doh("api.ipify.org", "104.26.12.205")
SPEED_IP = _doh("speed.cloudflare.com", "162.159.140.220")

def fetch_node(x):
    if x.get("ovpn_b64"):
        try:
            cfg = base64.b64decode(x["ovpn_b64"]).decode("utf-8", "replace")
        except Exception:
            return None
        return parse_node(cfg)
    cfg = None
    for att in range(2):
        try:
            cfg = base64.b64decode(json.loads(get(RAW + x["config"]["path"], 30))["openvpn_config_base64"]).decode("utf-8", "replace")
            break
        except Exception:
            if att == 1:
                return None
            time.sleep(2)
    return parse_node(cfg)

def parse_node(cfg):
    server = port = proto = None
    cipher, auth = "AES-128-CBC", "SHA1"
    for line in cfg.splitlines():
        f = line.split()
        if len(f) >= 3 and f[0] == "remote":
            server, port = f[1], int(f[2])
        elif len(f) >= 2 and f[0] == "proto":
            proto = f[1]
        elif len(f) >= 2 and f[0] == "cipher":
            cipher = f[1]
        elif len(f) >= 2 and f[0] == "auth":
            auth = f[1]
    if not server or not proto or not (proto.startswith("tcp") or proto.startswith("udp")):
        return None
    return {"name": "tmp", "type": "openvpn", "server": server, "port": port,
            "proto": "udp" if proto.startswith("udp") else "tcp",
            "cipher": cipher, "auth": auth, "ca": block(cfg, "ca"),
            "cert": block(cfg, "cert"), "key": block(cfg, "key")}

def dial(args):
    """Dial one node via mihomo; return (node, exit_ip, mbps)."""
    import yaml
    i, node, mihomo = args
    port = 19000 + i
    proxy = dict(node, name=f"dial-{i}")
    conf = {"mixed-port": port, "mode": "global", "log-level": "warning", "ipv6": False,
            "dns": {"enable": True, "ipv6": False, "nameserver": ["1.1.1.1", "8.8.8.8"]},
            "proxies": [proxy],
            "proxy-groups": [{"name": "GLOBAL", "type": "select", "proxies": [proxy["name"]]}]}
    tmp = tempfile.mkdtemp(prefix=f"dial{i}-")
    cfg = os.path.join(tmp, "c.yaml")
    with open(cfg, "w") as f:
        yaml.safe_dump(conf, f)
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    logf = open(os.path.join(tmp, "mihomo.log"), "w")
    p = subprocess.Popen([mihomo, "-f", cfg, "-d", tmp], stdout=logf,
                         stderr=subprocess.STDOUT, env=env)
    exit_ip, mbps = None, None
    try:
        time.sleep(2.5)
        for _ in range(3):
            r = subprocess.run(["curl", "-s", "-m", "10", "-x", f"socks5://127.0.0.1:{port}",
                                "--resolve", f"api.ipify.org:443:{IPIFY_IP}",
                                "https://api.ipify.org"], capture_output=True, text=True, env=env)
            if r.returncode == 0 and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", r.stdout.strip()):
                exit_ip = r.stdout.strip()
                break
            time.sleep(1)
        if exit_ip:
            r = subprocess.run(["curl", "-s", "-m", "8", "-o", "/dev/null", "-w",
                                "%{speed_download} %{size_download}", "-x", f"socks5://127.0.0.1:{port}",
                                "--resolve", f"speed.cloudflare.com:443:{SPEED_IP}",
                                "https://speed.cloudflare.com/__down?bytes=500000"],
                               capture_output=True, text=True, env=env)
            try:
                spd, size = r.stdout.split()
                if float(size) >= 200000:
                    mbps = round(float(spd) * 8 / 1e6, 1)
            except Exception:
                pass
    finally:
        p.terminate()
        try:
            p.wait(timeout=5)
        except Exception:
            p.kill()
        logf.close()
    if not exit_ip:
        try:
            tail = open(os.path.join(tmp, "mihomo.log")).read().strip().splitlines()[-2:]
            print("DIALFAIL", node["server"], node["port"], " | ".join(tail)[:1000], flush=True)
        except Exception:
            pass
    print("DIAL", node["server"], node["port"], "exit", exit_ip, "mbps", mbps, flush=True)
    return node, exit_ip, mbps

def dial_wave(args_list, wait_s=None, workers=50):
    """Dial in parallel, collecting whatever finished within wait_s
    (None = wait for all, old behaviour). Unfinished entries stay None;
    their threads end on their own and the caller exits via os._exit
    after saving state, so a hung dial cannot hold the round open."""
    from concurrent.futures import as_completed
    out = [None] * len(args_list)
    if not args_list:
        return out
    ex = ThreadPoolExecutor(min(workers, len(args_list)))
    futs = {ex.submit(dial, a): i for i, a in enumerate(args_list)}
    try:
        for fut in as_completed(futs, timeout=wait_s):
            try:
                out[futs[fut]] = fut.result()
            except Exception:
                out[futs[fut]] = None
    except Exception:
        print("dial wave wait cap hit, finished",
              sum(1 for r in out if r), "/", len(out), flush=True)
    ex.shutdown(wait=False, cancel_futures=True)
    return out

def official_entries(country, exclude_ips, deadline=None):
    """Current VPN Gate official API list (CSV, config inline base64).
    TCP and UDP configs both count as candidates. Empty on any failure:
    the mirror pool alone must keep working."""
    txt = None
    for url in OFFICIAL:
        if _expired(deadline, 10):
            print("official skipped, deadline", flush=True)
            break
        try:
            txt = get(url, _cap(deadline, 30))
            break
        except Exception as e:
            print("official fail", url, e, flush=True)
    if not txt:
        return []
    lines = [l for l in txt.splitlines() if l and not l.startswith("*")]
    out = []
    try:
        for r in csv.DictReader(io.StringIO("\n".join(lines))):
            if r.get("CountryShort") != country or not r.get("IP") or r["IP"] in exclude_ips:
                continue
            if not r.get("OpenVPN_ConfigData_Base64"):
                continue
            out.append({"ip": r["IP"], "country_code": country,
                        "speed_bps": int(r.get("Speed") or 0),
                        "num_vpn_sessions": int(r.get("NumVpnSessions") or 0),
                        "vpn_probe": {"status": "official"},
                        "ovpn_b64": r["OpenVPN_ConfigData_Base64"]})
    except Exception as e:
        print("official parse fail", e, flush=True)
        return []
    return out

EXCLUDE_COUNTRIES = {"CN", "HK", "TW"}

# Exit IPs chen's FlClash flagged 风险 (its risk DB source is not
# checkable from here): never admit a node dialing out via these,
# and seed recheck drops any seed whose dialed exit matches.
BLOCKED_EXITS = {"133.123.164.14", "119.244.197.254", "111.217.25.139", "175.132.193.61", "119.150.56.180", "180.53.69.80", "180.145.119.77", "126.80.182.134", "124.143.110.37", "217.178.27.181", "126.83.108.29", "123.219.119.164", "126.117.243.187", "114.183.229.143", "60.126.62.95", "122.131.251.197", "180.197.169.69", "114.19.189.11", "115.38.140.80", "218.110.245.248", "159.28.224.181", "126.36.92.138", "60.109.2.15", "217.178.28.252"}  # + ASAHI Net flagged, Open Computer Muse region-locked 2026-12-30

# Orgs Muse region-locks wholesale (Open Computer Network = OCN,
# NTT AS4713 org field; locked 180.53.69.80 2026-12-30 and
# 123.219.119.164 2026-12-31, both FlClash 住宅+优). Excluding the
# org costs ~122/2024 JP candidates (~6%, measured 2026-12-31),
# plenty remain. Org-exact, not whole AS4713 (other NTT orgs stay).
BLOCKED_ORGS = {"open computer network"}

def blocked_org(ia_entry):
    return str((ia_entry or {}).get("org") or "").strip().lower() in BLOCKED_ORGS

SEEN_PATH = os.path.join(os.environ.get("SEEDS_DIR", "rootfs/etc/app/seeds"), "seen.json")

def load_seen():
    try:
        d = json.load(open(SEEN_PATH))
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}

def save_seen(seen):
    os.makedirs(os.path.dirname(SEEN_PATH) or ".", exist_ok=True)
    with open(SEEN_PATH, "w") as f:
        json.dump(seen, f, sort_keys=True)

def list_countries(exclude=EXCLUDE_COUNTRIES):
    """All pool countries except CN/HK/TW, most nodes first.
    One pool fetch; monitor rotates through this list one country/run."""
    from collections import Counter
    d = json.loads(get(POOL, 60))
    c = Counter(x.get("country_code") for x in d["servers"]
                if x.get("country_code") and x.get("config"))
    return [cc for cc, _ in c.most_common() if cc not in exclude]

def replenish(country, need, exclude_ips, mihomo, deadline=None,
              pc_top=150, max_cand=200):
    """Return up to `need` new clean proxy dicts for one country,
    fastest first. Pool capped at 1200 speed-sorted entries (raised from 350 on 2026-12-28: seen exclusion exhausted the 350 slice, risk-clean candidates fell 6->1 over runs #31-34), all-source
    prefilter on top-pc_top IPs (default 150; reserve refill uses a
    smaller slice to spare source quota), at most max_cand dial
    candidates per run. With a deadline, each phase is time-capped and
    partial results are returned instead of overrunning the round;
    screening criteria are identical either way."""
    if country in EXCLUDE_COUNTRIES or need <= 0:
        print(country, "excluded or need<=0, skip", flush=True)
        return []
    seen = load_seen()
    seen_ips = set(seen.get(country) or [])
    base_exclude = set(exclude_ips) | BLOCKED_EXITS
    d = json.loads(get(POOL, _cap(deadline, 60)))
    rank = {"official": -1, "verified": 0, "unknown": 1, "failed": 2, None: 3}
    def build(excl):
        by = {}
        for x in d["servers"]:
            if x.get("country_code") != country or not x.get("config") or x["ip"] in excl:
                continue
            st = (x.get("vpn_probe") or {}).get("status")
            if st not in ("verified", "unknown", "failed"):
                continue
            if x["ip"] not in by or rank[st] < rank[(by[x["ip"]].get("vpn_probe") or {}).get("status")]:
                by[x["ip"]] = x
        off = official_entries(country, excl, deadline)
        entries = list(by.values()) + off
        pool = sorted(entries, key=lambda y: (rank[(y.get("vpn_probe") or {}).get("status")],
                                                   -int(y.get("speed_bps") or 0),
                                                   int(y.get("num_vpn_sessions") or 0)))[:1200]
        return by, off, entries, pool
    print(country, "seen excluded", len(seen_ips), flush=True)
    by, off, entries, pool = build(base_exclude | seen_ips)
    if len(pool) < 50 and seen_ips:
        # Seen exhausted the candidate pool (JP 2026-12-29: seen=1894,
        # pool=35, country-match=0, added=0 x4 rounds): reset this
        # country's seen and re-screen; risk gates unchanged, blocked
        # exits stay excluded.
        print(country, "seen reset (pool exhausted)", len(seen_ips), flush=True)
        seen_ips = set()
        seen[country] = []
        save_seen(seen)
        by, off, entries, pool = build(base_exclude)
    print(country, "pool", len(pool), "mirror", len(by), "official", len(off),
          "union_ip", len({x["ip"] for x in entries}), flush=True)
    if _expired(deadline, 30):
        print(country, "RESULT REPLENISH deadline_hit phase=pool", flush=True)
        return []
    ia = ipapi_batch(list(dict.fromkeys(x["ip"] for x in pool[:600])), deadline)
    # Prefilter only: country must match (hosting/Business/home all OK).
    # The binding all-source risk gate runs on the dialed exit below.
    home = [x for x in pool if (a := ia.get(x["ip"])) and a["countryCode"] == country and not blocked_org(a)]
    print(country, "ip-api country-match", len(home), flush=True)
    if not home and pool:
        # ip-api down: pool entries already carry the mirror/official
        # country_code == country, so use that as the PREFILTER only.
        # The binding exit gate still verifies exit country (ip-api,
        # or IP2Location when ip-api has no data) plus the full risk
        # gate, so no admission standard is lowered.
        home = list(pool)
        print(country, "ip-api down, pool country_code fallback",
              len(home), flush=True)
    if not home:
        print(country, "RESULT REPLENISH no country-match (ip-api down?)",
              flush=True)
        return []
    home_ips = list(dict.fromkeys(x["ip"] for x in home))
    # All-source prefilter on entry IP (binding gate re-checks the exit
    # strictly): proxycheck top-150 fastest; ip-api/IP2 prefilter drops
    # only known-bad marks, unknown survives to the exit gate so a
    # source quota outage cannot wipe the candidate list.
    pc = proxycheck(home_ips[:pc_top], deadline)
    # IPs a source actually answered for count as screened: without
    # this, every run re-checks the same fastest marked slice and
    # risk-clean candidates stay 0-4 (runs #35-46). Unanswered IPs
    # (quota gap) are NOT marked seen.
    checked = set(pc)
    cand = [x for x in home if pc_all_clean(pc.get(x["ip"]))
            and (ia.get(x["ip"]) or {}).get("proxy") is not True]
    # Three-source fallback (chen 2026-12-28 19:58): IPs proxycheck did
    # not answer for (quota out / beyond top-150) still enter as
    # candidates when IP2Location is clean and ip-api does not mark
    # proxy; the binding exit gate re-checks all three sources strictly.
    rest = [ip for ip in home_ips[:pc_top + 100] if ip not in pc]
    if rest:
        ip2 = ip2location(rest, deadline)
        cand += [x for x in home if x["ip"] in ip2
                 and ip2[x["ip"]].get("is_proxy") is False
                 and (ia.get(x["ip"]) or {}).get("proxy") is not True]
        print(country, "proxycheck answered", len(pc),
              "three-source fallback candidates", len(cand),
              "of rest", len(rest), flush=True)
    cand_ip2 = ip2location(list(dict.fromkeys(x["ip"] for x in cand)), deadline)
    cand = [x for x in cand
            if (cand_ip2.get(x["ip"]) or {}).get("is_proxy") is not True]
    if len(home) <= 200 and len(cand) < len(home):
        # Small pool (US ~100): entry-IP prefilter keeps picking dead
        # volunteers (run #54 dial ok 0/43). Dial every country-match
        # node instead; the binding exit gate still decides clean.
        print(country, "small pool, dial all country-match", len(home),
              "instead of prefiltered", len(cand), flush=True)
        cand = list(home)
    cand = cand[:max_cand]
    print(country, "risk-clean candidates", len(cand), flush=True)
    # Record screened candidate IPs so next run skips them (chen 2026-12-28).
    seen[country] = sorted(seen_ips | checked | {x["ip"] for x in cand})
    save_seen(seen)
    print(country, "seen now", len(seen[country]), flush=True)
    if _expired(deadline, 20):
        print(country, "RESULT REPLENISH deadline_hit phase=prefilter", flush=True)
        return []
    fetched = []
    if cand:
        from concurrent.futures import as_completed
        ex = ThreadPoolExecutor(16)
        futs = [ex.submit(fetch_node, x) for x in cand]
        wait_s = None if deadline is None else max(10, _remaining(deadline) * 0.25)
        try:
            for fut in as_completed(futs, timeout=wait_s):
                try:
                    n = fut.result()
                except Exception:
                    n = None
                if n:
                    fetched.append(n)
        except Exception:
            print(country, "fetch wait cap hit, got", len(fetched), flush=True)
        ex.shutdown(wait=False, cancel_futures=True)
    seen_nodes, nodes = set(), []
    for n in fetched:
        k = (n["server"], n["port"], n["proto"])
        if k not in seen_nodes:
            seen_nodes.add(k)
            nodes.append(n)
    print(country, "nodes", len(nodes), "tcp", sum(1 for n in nodes if n["proto"] == "tcp"),
          "udp", sum(1 for n in nodes if n["proto"] == "udp"), flush=True)
    wait_s = None if deadline is None else max(15, _remaining(deadline) * 0.45)
    res = dial_wave([(i, n, mihomo) for i, n in enumerate(nodes)], wait_s)
    ok = [(n, e, s) for r in res if r for n, e, s in [r] if e]
    print(country, "dial ok", len(ok), "/", len(res), flush=True)
    if not ok:
        return []
    exits = sorted({e for _, e, _ in ok})
    # Exit-gate sources in parallel: serial fraud alone used to eat
    # minutes when many exits passed the dial.
    with ThreadPoolExecutor(4) as ex:
        f_ia = ex.submit(ipapi_batch, exits, deadline)
        f_pc = ex.submit(proxycheck, exits, deadline)
        f_fr = ex.submit(fraud_batch, exits, deadline)
        f_ip2 = ex.submit(ip2location, exits, deadline)
        eia, epc, fr, eip2 = f_ia.result(), f_pc.result(), f_fr.result(), f_ip2.result()
    good = []
    for n, e, s in ok:
        a = eia.get(e) or {}
        exit_cc = a.get("countryCode") or (eip2.get(e) or {}).get("country_code")
        print("EXITCHECK", country, n["server"], "exit", e, "cc", exit_cc,
              "hosting", a.get("hosting"), "pc", epc.get(e), "fraud", fr.get(e), flush=True)
        if exit_cc != country:
            continue
        if e in BLOCKED_EXITS:
            print("RISK", country, e, False, "flclash-flagged-exit", flush=True)
            continue
        if blocked_org(a):
            print("RISK", country, e, False, "blocked-org", flush=True)
            continue
        clean, src = risk_clean(e, a, epc.get(e), fr.get(e), eip2.get(e))
        print("RISK", country, e, clean, src, flush=True)
        if not clean:
            continue
        # Home label stays strict (chen 2026-12-28 18:28): only exit
        # proxycheck type=Residential counts as home broadband.
        # Business/hosting/fallback-unknown nodes may join the pool but
        # are never labelled or counted as home.
        exit_type = (epc.get(e) or {}).get("type")
        n = dict(n, _exit_type=exit_type, _risk_src=src)
        good.append((-(s or 0), fr[e], n, e, s))
        print("PASS", country, n["server"], "exit", e, "mbps", s,
              "fraud", fr.get(e), "exit_type", exit_type, "src", src,
              "kind", "home" if exit_type == "Residential" else "nonhome",
              flush=True)
    good.sort(key=lambda t: (t[0], t[1]))
    # Stability: re-dial each passing node once; only nodes that connect
    # again (same exit) count. Final order by slower of the two speeds.
    seen, cand2 = set(), []
    for _, frv, n, e, s in good:
        if n["server"] in seen:
            continue
        seen.add(n["server"])
        cand2.append((n, e, s, frv))
    stable = []
    if cand2:
        wait_s = None if deadline is None else max(10, _remaining(deadline) - 5)
        res2 = dial_wave([(1000 + i, n, mihomo)
                          for i, (n, e, s, frv) in enumerate(cand2)], wait_s)
        for (n, e, s, frv), r2 in zip(cand2, res2):
            _, e2, s2 = r2 if r2 else (n, None, None)
            ok2 = bool(e2) and e2 == e and s and s2 \
                and min(s, s2) >= 0.5 \
                and min(s, s2) / max(s, s2) >= 0.3
            print("REDIAL", country, n["server"], "exit", e2, "mbps", s2,
                  "stable" if ok2 else "UNSTABLE", flush=True)
            if ok2:
                n = dict(n, speed_mbps=min(s, s2),
                         speed_ts=int(time.time()))
                stable.append((-(min(s or 0, s2 or 0)), frv, n))
    stable.sort(key=lambda t: (t[0], t[1]))
    print(country, "stable", len(stable), "/", len(cand2), flush=True)
    return [n for _, _, n in stable[:need]]

if __name__ == "__main__":
    print(replenish(sys.argv[1], int(sys.argv[2]), set(), sys.argv[3] if len(sys.argv) > 3 else "mihomo"))
