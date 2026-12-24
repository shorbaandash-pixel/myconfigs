from collections import Counter
import concurrent.futures
from datetime import datetime, timezone
import json
import os
import subprocess
import time
import v2_core as core

BENCHMARK_ONLY = False

# فقط ۱۷ کانال الماس با نرخ سلامت ۳۵٪ تا ۱۰۰٪
CHANNELS = [
    "ConfigsHUB",
    "V2rayNG_Fast",
    "Network_442",
    "V2ray_Collector",
    "VPNBaz",
    "proxy_kafee",
    "v2raybaaz",
    "ConfigV2rayNG",
    "vpn_ioss",
    "FarazV2ray",
    "Outline_Vpn",
    "V2ray_Alpha",
    "VmessProtocol",
    "V2ray_Official",
    "ex_proxies",
    "v2ray_free_conf",
    "v2ray_configs_pool",
]

SUB_URLS = [
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt",
]

CF_CLEAN_URLS = ["https://raw.githubusercontent.com/ircfspace/cf-clean-ips/main/ip.txt"]
DEFAULT_CF_IPS = [
    "104.16.132.229", "104.18.32.7", "162.159.135.42",
    "172.67.74.226", "104.21.48.100", "188.114.96.3",
    "188.114.97.3", "104.17.148.22",
]
CF_PORTS = {80, 443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8080, 8443, 8880}

XRAY_BIN, SB_BIN = "./xray", "./sing-box"
SB_TEST_URL = "https://www.gstatic.com/generate_204"
CF_URL, CF_BYTES, CF_MAX_MS = "https://speed.cloudflare.com/__down?bytes=300000", 300000, 3200
STAGES = [(300000, 3200), (200000, 2400), (400000, 3600)]

MAX_WORKERS = 30
MAX_TOTAL_CANDS = 1400
MAX_R1_SURVIVORS = 400
MAX_SB_TEST, MAX_CF_TEST = 120, 90
MAX_SAVE_ALL, MAX_SAVE_REALITY, MAX_SAVE_HY2, MAX_SAVE_CF = 150, 100, 40, 50


def is_ws_tls(info):
    return info.get("security") == "tls" and info.get("net") in ("ws", "httpupgrade", "xhttp")


def has_insecure_flag(uri):
    low = uri.lower()
    return any(x in low for x in ("allowinsecure=1", "allowinsecure=true", "insecure=1", "insecure=true"))


def main():
    has_xray, has_sb = os.path.exists(XRAY_BIN), os.path.exists(SB_BIN)
    if not has_xray:
        raise RuntimeError("xray binary not found!")
    xv = subprocess.run([XRAY_BIN, "version"], capture_output=True, text=True)
    print("Xray:", (xv.stdout or xv.stderr).splitlines()[0], flush=True)
    if has_sb:
        sv = subprocess.run([SB_BIN, "version"], capture_output=True, text=True)
        print("sing-box:", (sv.stdout or sv.stderr).splitlines()[0], flush=True)

    tg_uris, sub_uris = [], []
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        tg_futs = [ex.submit(core.fetch_tg, ch) for ch in CHANNELS]
        sub_futs = [ex.submit(core.fetch_sub, u) for u in SUB_URLS]
        for fut in concurrent.futures.as_completed(tg_futs):
            src, items, err = fut.result()
            if err:
                print(f"{src}: err ({err[:60]})", flush=True)
            elif items:
                tg_uris.extend(reversed(items))
        for fut in concurrent.futures.as_completed(sub_futs):
            src, items, err = fut.result()
            if err:
                print(f"{src}: err ({err[:60]})", flush=True)
            elif items:
                sub_uris.extend(items)

    print(f"Layer 1: TG-Elite={len(tg_uris)} | Subs={len(sub_uris)}", flush=True)

    xray_map, sb_map, tg_keys = {}, {}, set()
    for is_tg, uri in [(True, u) for u in tg_uris] + [(False, u) for u in sub_uris]:
        uri = uri.strip()
        if has_insecure_flag(uri):
            continue
        if uri.lower().startswith(("hy2://", "hysteria2://", "tuic://")):
            info = core.parse_singbox(uri)
            if info and info["key"] not in sb_map:
                sb_map[info["key"]] = (uri, info)
        else:
            info = core.parse_xray(uri)
            if info:
                if is_tg:
                    tg_keys.add(info["key"])
                if info["key"] not in xray_map:
                    xray_map[info["key"]] = (uri, info)

    tg_cands = sorted([v for k, v in xray_map.items() if k in tg_keys], key=lambda x: core.priority_rank(x[1]))
    sub_only = [v for k, v in xray_map.items() if k not in tg_keys]
    sub_ws = [e for e in sub_only if is_ws_tls(e[1])]
    sub_rest = sorted([e for e in sub_only if not is_ws_tls(e[1])], key=lambda x: core.priority_rank(x[1]))
    sub_cands = (sub_ws[:300] + sub_rest)[:max(0, MAX_TOTAL_CANDS - len(tg_cands))]

    xray_cands = (tg_cands + sub_cands)[:MAX_TOTAL_CANDS]
    sb_cands = list(sb_map.values())[:MAX_SB_TEST]
    print(f"Layer 2 unique: TG={len(tg_cands)} | Sub={len(sub_cands)} | Total={len(xray_cands)} | SB={len(sb_cands)}", flush=True)

    # ۳ موج تست: 300KB -> 200KB -> 400KB
    stage_logs, survivors = [], []
    for idx, (req_bytes, max_ms) in enumerate(STAGES, 1):
        url = f"https://speed.cloudflare.com/__down?bytes={req_bytes}"
        to_test = xray_cands if idx == 1 else [(x["uri"], x) for x in survivors]
        if not to_test:
            stage_logs.append(f"R{idx}({req_bytes//1000}KB)=0")
            break
        passed = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
            for res in ex.map(lambda e: core.test_xray_item(e, XRAY_BIN, url, req_bytes), to_test):
                if res and res["ms"] <= max_ms:
                    passed.append(res)
        passed.sort(key=lambda x: x["ms"])
        if idx == 1:
            passed = passed[:MAX_R1_SURVIVORS]
        survivors = passed
        stage_logs.append(f"R{idx}({req_bytes//1000}KB)={len(survivors)}")
        print(f"Stage {idx}/3 ({req_bytes//1000}KB <= {max_ms}ms): {len(survivors)} passed", flush=True)
        if idx < len(STAGES) and survivors:
            time.sleep(3)

    xray_ok = survivors
    sb_ok = []
    if has_sb and sb_cands:
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
            for res in ex.map(lambda e: core.test_sb_item(e, SB_BIN, SB_TEST_URL), sb_cands):
                if res and res["ms"] <= 2500:
                    sb_ok.append(res)

    all_working = xray_ok + sb_ok
    core.lookup_countries(all_working)
    all_working = [x for x in all_working if x.get("country") != "IR"]
    all_working.sort(key=lambda x: x["ms"])
    for x in all_working:
        x["final_uri"] = core.relabel_uri(x["uri"], f"{core.country_flag(x.get('country', ''))} {x.get('country') or 'XX'} | {x['proto']} | {x['ms']}ms")

    cf_ips = core.load_cf_clean_ips(CF_CLEAN_URLS, DEFAULT_CF_IPS)
    cf_sources = []
    for x in xray_ok:
        if is_ws_tls(x) and x.get("port") in CF_PORTS:
            ip = core.resolve_host(x.get("address", ""))
            if ip and core.is_cf_ip(ip):
                cf_sources.append(x)
        if len(cf_sources) >= 30:
            break

    cf_rewritten, cf_seen = [], set()
    for idx, src in enumerate(cf_sources):
        for offset in range(min(3, len(cf_ips))):
            new_uri = core.rewrite_cf_uri(src["uri"], cf_ips[(idx + offset) % len(cf_ips)])
            info = core.parse_xray(new_uri) if new_uri else None
            if info and info["key"] not in cf_seen:
                cf_seen.add(info["key"])
                cf_rewritten.append((new_uri, info))

    cf_ok = []
    if cf_rewritten:
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
            for res in ex.map(lambda e: core.test_xray_item(e, XRAY_BIN, CF_URL, CF_BYTES), cf_rewritten[:MAX_CF_TEST]):
                if res and res["ms"] <= CF_MAX_MS:
                    cf_ok.append(res)
        cf_ok.sort(key=lambda x: x["ms"])
        for x in cf_ok:
            x["final_uri"] = core.relabel_uri(x["uri"], f"⚡ CF-CLEAN | {x['proto']} | {x['ms']}ms")

    top_all = [x["final_uri"] for x in all_working[:MAX_SAVE_ALL]]
    top_reality = [x["final_uri"] for x in all_working if x["proto"] == "REALITY"][:MAX_SAVE_REALITY]
    top_hy2 = [x["final_uri"] for x in all_working if x["proto"] in ("HY2", "TUIC")][:MAX_SAVE_HY2]
    top_cf = [x["final_uri"] for x in cf_ok[:MAX_SAVE_CF]]

    core.write_if_nonempty("configs.txt", top_all)
    core.write_if_nonempty("reality.txt", top_reality)
    core.write_if_nonempty("hy2_tuic.txt", top_hy2)
    core.write_if_nonempty("clean_cf.txt", top_cf)

    auto_cfg = core.build_auto_xray_json(cf_ok + xray_ok)
    if auto_cfg:
        for ob in auto_cfg.get("outbounds", []):
            st = ob.get("streamSettings", {})
            if st.get("security") == "reality" and "sockopt" in st:
                del st["sockopt"]
        with open("auto_xray.json", "w", encoding="utf-8") as f:
            json.dump(auto_cfg, f, indent=2, ensure_ascii=False)

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    report = [
        f"Updated: {now}",
        f"Sources -> TG-Elite: {len(tg_uris)} | Subs: {len(sub_uris)}",
        f"Unique Xray: {len(xray_map)} | Unique SB: {len(sb_map)}",
        f"Stages: {' -> '.join(stage_logs)}",
        f"Final elite (non-IR): {len(all_working)}",
        f"Saved -> configs: {len(top_all)} | reality: {len(top_reality)} | hy2_tuic: {len(top_hy2)} | clean_cf: {len(top_cf)}",
        f"Protocols: {dict(Counter(x['proto'] for x in all_working))}",
        f"Top Countries: {dict(Counter(x.get('country') or 'XX' for x in all_working[:MAX_SAVE_ALL]).most_common(10))}",
    ]
    if all_working:
        report.append(f"Fastest (400KB): {all_working[0]['ms']} ms | Slowest saved: {all_working[:MAX_SAVE_ALL][-1]['ms']} ms")
    with open("stats.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(report) + "\n")
    print("\n" + "\n".join(report), flush=True)


if __name__ == "__main__":
    main()