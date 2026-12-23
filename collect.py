import html, re, urllib.request

CHANNELS = [
    # کانال‌های قبلی (prrofile_purple حذف شد)
    "v2rayngvpn",
    "FreakConfig",
    "free_vpn02",
    "VPNBaz",
    # کانال‌های جدید خودت
    "FarazV2ray",
    "Artemisvpn1",
    "v2raybaaz",
    "proxy_kafee",
    "ex_proxies",
    "v2rayvpno",
    # کانال‌های پیشنهادی اضافه‌شده
    "meli_proxyy",
    "V2ray_Alpha",
    "v2ray_free_conf",
    "V2rayNGmat",
    "PrivateVPNs",
    "DirectVPN",
    "v2ray_outlineir",
    "FreeV2rays",
    "v2line",
]

PATTERN = re.compile(
    r'(?:vless|vmess|trojan|ss|ssr|hy2|hysteria2|tuic)://[^\s<>"\'`]+',
    re.IGNORECASE
)

found = {}
for ch in CHANNELS:
    url = f"https://t.me/s/{ch}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
        text = html.unescape(re.sub(r'<[^>]+>', '\n', raw))
        matches = PATTERN.findall(text)
        before = len(found)
        for m in matches:
            found[m.strip()] = True
        print(f"@{ch}: {len(matches)} found ({len(found) - before} new)")
    except Exception as e:
        print(f"@{ch}: error ({e})")

with open("configs.txt", "w", encoding="utf-8") as f:
    f.write("\n".join(found.keys()) + ("\n" if found else ""))

print(f"Saved {len(found)} unique configs to configs.txt")