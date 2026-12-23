import html, re, urllib.request

CHANNELS = [
    "prrofile_purple",
    "v2rayngvpn",
    "FreakConfig",
    "free_vpn02",
    "VPNBaz",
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
        for m in PATTERN.findall(text):
            found[m.strip()] = True
        print(f"@{ch}: ok (total={len(found)})")
    except Exception as e:
        print(f"@{ch}: error ({e})")

with open("configs.txt", "w", encoding="utf-8") as f:
    f.write("\n".join(found.keys()) + ("\n" if found else ""))

print(f"Saved {len(found)} unique configs to configs.txt")
