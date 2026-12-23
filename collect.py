import concurrent.futures
import html
import re
import urllib.request

CHANNELS = [
    "ConfigV2rayNG",
    "v2raybaaz",
    "V2ray_Alpha",
    "Outline_Vpn",
    "v2rayngvpn",
    "meli_proxyy",
    "ex_proxies",
    "v2ray_configs_pool",
    "FarazV2ray",
    "FreakConfig",
    "proxy_kafee",
    "configV2rayForFree",
    "FreeV2rays",
    "Surfboardv2ray",
    "v2rayvpno",
    "v2ray_free_conf",
    "ConfigsHUB",
    "free4allVPN",
    "vpn_ioss",
    "PrivateVPNs",
    "DirectVPN",
    "v2ray_outlineir",
    "VPNBaz",
    "v2ray_reality_new",
    "Network_442",
    "Artemisvpn1",
    "v2rayNG_Config",
]

PATTERN = re.compile(
    r'(?:vless|vmess|trojan|ss|ssr|hy2|hysteria2|tuic)://[^\s<>"\'`]+',
    re.IGNORECASE,
)


def fetch_channel(ch):
    try:
        req = urllib.request.Request(
            f"https://t.me/s/{ch}",
            headers={"User-Agent": "Mozilla/5.0"},
        )
        with urllib.request.urlopen(req, timeout=12) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
        text = html.unescape(re.sub(r"<[^>]+>", "\n", raw))
        return ch, PATTERN.findall(text), None
    except Exception as e:
        return ch, [], str(e)


def main():
    found = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        for ch, matches, err in ex.map(fetch_channel, CHANNELS):
            if err:
                print(f"@{ch}: err ({err})")
            else:
                before = len(found)
                for m in matches:
                    found[m.strip()] = True
                print(f"@{ch}: {len(matches)} ({len(found) - before} new)")

    print(f"\nTotal unique configs: {len(found)}")
    if found:
        with open("configs.txt", "w", encoding="utf-8") as f:
            f.write("\n".join(found.keys()) + "\n")
        print("Saved all configs to configs.txt (no testing)")
    else:
        print("No configs found; keeping previous configs.txt")


if __name__ == "__main__":
    main()