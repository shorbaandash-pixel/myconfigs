import base64
from collections import Counter
import concurrent.futures
from datetime import datetime, timezone
import html
import ipaddress
import json
import os
import re
import socket
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request

# ---------- Sources ----------
CHANNELS = [
    "ConfigV2rayNG", "v2raybaaz", "V2ray_Alpha", "Outline_Vpn",
    "v2rayngvpn", "meli_proxyy", "ex_proxies", "v2ray_configs_pool",
    "FarazV2ray", "FreakConfig", "proxy_kafee", "configV2rayForFree",
    "FreeV2rays", "Surfboardv2ray", "v2rayvpno", "v2ray_free_conf",
    "ConfigsHUB", "free4allVPN", "vpn_ioss", "PrivateVPNs",
    "DirectVPN", "v2ray_outlineir", "VPNBaz", "v2ray_reality_new",
    "Network_442", "Artemisvpn1", "v2rayNG_Config",
]

SUB_URLS = [
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt",
]

CF_CLEAN_URLS = [
    "https://raw.githubusercontent.com/ircfspace/cf-clean-ips/main/ip.txt",
]

DEFAULT_CF_IPS = [
    "104.16.132.229", "104.18.32.7", "162.159.135.42",
    "172.67.74.226", "104.21.48.100", "188.114.96.3",
    "188.114.97.3", "104.17.148.22",
]

CF_CIDRS = [ipaddress.ip_network(c) for c in [
    "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "104.16.0.0/13", "104.24.0.0/14", "108.162.192.0/18",
    "131.0.72.0/22", "141.101.64.0/18", "162.158.0.0/15",
    "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
    "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
]]

CF_PORTS = {80, 443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8080, 8443, 8880}

# ---------- Engine Config ----------
XRAY_BIN = "./xray"
SB_BIN = "./sing-box"
TEST_URL = "https://speed.cloudflare.com/__down?bytes=32000"
MIN_BYTES = 32000
SB_TEST_URL = "https://www.gstatic.com/generate_204"

MAX_XRAY_TEST = 700
MAX_SB_TEST = 120
MAX_CF_TEST = 80
MAX_WORKERS = 25

MAX_SAVE_ALL = 200
MAX_SAVE_REALITY = 80
MAX_SAVE_HY2 = 50
MAX_SAVE_CF = 60
MAX_AUTO_NODES = 20

PATTERN = re.compile(
    r'(?:vless|vmess|trojan|hy2|hysteria2|tuic)://[^\s<>"\'`]+',
    re.IGNORECASE,
)

# ---------- Helpers ----------
def b64decode_str(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * ((4 - len(s) % 4) % 4)
    return base64.b64decode(s).decode("utf-8", errors="ignore")


def b64encode_str(s):
    return base64.b64encode(s.encode("utf-8")).decode("ascii")


def get_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except Exception:
        return False


def is_bad_host(host):
    if not host:
        return True
    low = host.strip().lower()
    if low in ("localhost", "127.0.0.1", "0.0.0.0", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(low)
        if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast:
            return True
    except ValueError:
        pass
    return False


def is_cf_ip(host):
    try:
        ip = ipaddress.ip_address(host)
        return any(ip in net for net in CF_CIDRS)
    except Exception:
        return False


def country_flag(code):
    if not code or len(code) != 2 or not code.isalpha():
        return "🌐"
    return "".join(chr(127397 + ord(c)) for c in code.upper())


def http_get(url, timeout=12):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


# ---------- Layer 1: Multi-Source Collection ----------
def fetch_tg(ch):
    try:
        raw = http_get(f"https://t.me/s/{ch}", timeout=12)
        text = html.unescape(re.sub(r"<[^>]+>", "\n", raw))
        return f"tg:@{ch}", PATTERN.findall(text), None
    except Exception as e:
        return f"tg:@{ch}", [], str(e)


def fetch_sub(url):
    try:
        raw = http_get(url, timeout=15).strip()
        items = PATTERN.findall(raw)
        if len(items) < 5:
            try:
                decoded = b64decode_str(raw)
                items.extend(PATTERN.findall(decoded))
            except Exception:
                pass
        name = url.split("/")[3] + "/" + url.split("/")[4]
        return f"sub:{name}", items, None
    except Exception as e:
        return f"sub:{url}", [], str(e)


def load_cf_clean_ips():
    ips = []
    for url in CF_CLEAN_URLS:
        try:
            raw = http_get(url, timeout=8)
            for line in raw.splitlines():
                cand = line.strip().split()[0]
                if is_ip(cand) and is_cf_ip(cand) and cand not in ips:
                    ips.append(cand)
        except Exception:
            pass
    for ip in DEFAULT_CF_IPS:
        if ip not in ips:
            ips.append(ip)
    return ips[:10]


# ---------- Layer 2: Parsing & Deep Deduplication ----------
def build_stream(net, security, sni, fp, alpn, pbk, sid, spx, host, path, header_type, service_name, mode, address):
    net = (net or "tcp").lower()
    if net == "splithttp":
        net = "xhttp"
    security = (security or "none").lower()
    if security not in ("tls", "reality"):
        return None

    stream = {"network": net}
    if security == "tls":
        stream["security"] = "tls"
        ts = {}
        if sni:
            ts["serverName"] = sni
        elif host and "," not in host:
            ts["serverName"] = host
        if fp:
            ts["fingerprint"] = fp
        if alpn:
            alpn_list = [x.strip() for x in alpn.split(",") if x.strip()]
            if alpn_list:
                ts["alpn"] = alpn_list
        stream["tlsSettings"] = ts
    else:
        if not pbk:
            return None
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "serverName": sni or address,
            "publicKey": pbk,
            "shortId": sid or "",
            "spiderX": spx or "/",
            "fingerprint": fp or "chrome",
        }

    if net == "ws":
        ws = {"path": path or "/"}
        if host:
            ws["host"] = host
        stream["wsSettings"] = ws
    elif net == "grpc":
        gs = {"serviceName": service_name or path or ""}
        if mode == "multi":
            gs["multiMode"] = True
        stream["grpcSettings"] = gs
    elif net == "httpupgrade":
        hu = {"path": path or "/"}
        if host:
            hu["host"] = host
        stream["httpupgradeSettings"] = hu
    elif net == "xhttp":
        xh = {"path": path or "/"}
        if host:
            xh["host"] = host
        stream["xhttpSettings"] = xh
    elif net == "tcp":
        if header_type == "http":
            req = {"path": [path or "/"]}
            if host:
                req["headers"] = {"Host": [host]}
            stream["tcpSettings"] = {"header": {"type": "http", "request": req}}
    elif net in ("h2", "http"):
        hs = {"path": path or "/"}
        if host:
            hs["host"] = [h.strip() for h in host.split(",") if h.strip()]
        stream["network"] = "http"
        stream["httpSettings"] = hs
    else:
        return None
    return stream


def parse_xray(uri):
    try:
        low = uri.lower()
        if low.startswith("vless://"):
            u = urllib.parse.urlsplit(uri)
            if not u.hostname or not u.port or not u.username or is_bad_host(u.hostname):
                return None
            qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
            q = lambda k, d="": qs.get(k, [d])[0]
            sec = q("security", "none").lower()
            net = q("type", "tcp").lower()
            uid = urllib.parse.unquote(u.username)
            settings = {
                "address": u.hostname,
                "port": u.port,
                "id": uid,
                "encryption": q("encryption", "none") or "none",
            }
            if q("flow"):
                settings["flow"] = q("flow")
            stream = build_stream(
                net, sec, q("sni"), q("fp"), q("alpn"),
                q("pbk"), q("sid"), q("spx"), q("host"), q("path"),
                q("headerType"), q("serviceName"), q("mode"), u.hostname,
            )
            if not stream:
                return None
            fp_key = ("vless", u.hostname.lower(), u.port, uid, net, q("path"), q("sni").lower(), sec)
            return {
                "outbound": {"protocol": "vless", "settings": settings, "streamSettings": stream},
                "proto": "REALITY" if sec == "reality" else "VLESS",
                "security": sec,
                "net": net,
                "address": u.hostname,
                "port": u.port,
                "key": fp_key,
            }

        if low.startswith("trojan://"):
            u = urllib.parse.urlsplit(uri)
            if not u.hostname or not u.port or not u.username or is_bad_host(u.hostname):
                return None
            qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
            q = lambda k, d="": qs.get(k, [d])[0]
            sec = q("security", "tls").lower()
            net = q("type", "tcp").lower()
            pw = urllib.parse.unquote(u.username)
            stream = build_stream(
                net, sec, q("sni"), q("fp"), q("alpn"),
                q("pbk"), q("sid"), q("spx"), q("host"), q("path"),
                q("headerType"), q("serviceName"), q("mode"), u.hostname,
            )
            if not stream:
                return None
            fp_key = ("trojan", u.hostname.lower(), u.port, pw, net, q("path"), q("sni").lower(), sec)
            return {
                "outbound": {"protocol": "trojan", "settings": {"address": u.hostname, "port": u.port, "password": pw}, "streamSettings": stream},
                "proto": "TROJAN",
                "security": sec,
                "net": net,
                "address": u.hostname,
                "port": u.port,
                "key": fp_key,
            }

        if low.startswith("vmess://"):
            body = uri[8:].split("#", 1)[0]
            d = json.loads(b64decode_str(body))
            addr = str(d.get("add", "")).strip()
            port = int(d.get("port", 0))
            uid = str(d.get("id", "")).strip()
            if not addr or not port or not uid or is_bad_host(addr):
                return None
            net = str(d.get("net", "tcp")).lower()
            sec = str(d.get("tls", "")).lower()
            stream = build_stream(
                net, sec, d.get("sni", ""), d.get("fp", ""), d.get("alpn", ""),
                "", "", "", d.get("host", ""), d.get("path", ""),
                d.get("type", ""), d.get("path", ""), "", addr,
            )
            if not stream:
                return None
            fp_key = ("vmess", addr.lower(), port, uid, net, str(d.get("path", "")), str(d.get("sni", "")).lower(), sec)
            return {
                "outbound": {"protocol": "vmess", "settings": {"address": addr, "port": port, "id": uid, "security": d.get("scy") or "auto"}, "streamSettings": stream},
                "proto": "VMESS",
                "security": sec,
                "net": net,
                "address": addr,
                "port": port,
                "key": fp_key,
            }
    except Exception:
        return None
    return None


def parse_singbox(uri):
    try:
        u = urllib.parse.urlsplit(uri)
        scheme = u.scheme.lower()
        if not u.hostname or not u.port or is_bad_host(u.hostname):
            return None
        qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        q = lambda k, d="": qs.get(k, [d])[0]
        sni = q("sni") or u.hostname

        if scheme in ("hy2", "hysteria2"):
            pw = urllib.parse.unquote(u.username or "")
            ob = {
                "type": "hysteria2",
                "tag": "proxy",
                "server": u.hostname,
                "server_port": u.port,
                "password": pw,
                "tls": {"enabled": True, "server_name": sni, "insecure": q("insecure", "0") in ("1", "true")},
            }
            if q("obfs") and q("obfs-password"):
                ob["obfs"] = {"type": q("obfs"), "password": q("obfs-password")}
            return {
                "outbound": ob,
                "proto": "HY2",
                "address": u.hostname,
                "key": ("hy2", u.hostname.lower(), u.port, pw, sni.lower()),
            }

        if scheme == "tuic":
            uid = urllib.parse.unquote(u.username or "")
            pw = urllib.parse.unquote(u.password or "")
            if not uid:
                return None
            alpn_list = [x.strip() for x in q("alpn", "h3").split(",") if x.strip()]
            ob = {
                "type": "tuic",
                "tag": "proxy",
                "server": u.hostname,
                "server_port": u.port,
                "uuid": uid,
                "password": pw,
                "congestion_control": q("congestion_control", "bbr"),
                "tls": {"enabled": True, "server_name": sni, "alpn": alpn_list, "insecure": q("allow_insecure", "0") in ("1", "true")},
            }
            return {
                "outbound": ob,
                "proto": "TUIC",
                "address": u.hostname,
                "key": ("tuic", u.hostname.lower(), u.port, uid, sni.lower()),
            }
    except Exception:
        return None
    return None


def priority_rank(item):
    p = item["proto"]
    if p == "REALITY":
        return 0
    if p == "VLESS":
        return 1
    if p == "TROJAN":
        return 2
    return 3


# ---------- Layer 3: Dual-Core Real Testing ----------
def test_xray_item(entry):
    uri, info = entry
    port = get_free_port()
    cfg = {
        "log": {"loglevel": "error"},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"udp": False}}],
        "outbounds": [info["outbound"]],
    }
    tmp_path = None
    proc = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(cfg, tf)
            tmp_path = tf.name
        proc = subprocess.Popen(
            [XRAY_BIN, "run", "-c", tmp_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.45)
        if proc.poll() is not None:
            return None
        t0 = time.monotonic()
        res = subprocess.run(
            [
                "curl", "-s", "-o", "/dev/null", "-w", "%{http_code} %{size_download}",
                "--socks5-hostname", f"127.0.0.1:{port}",
                "--connect-timeout", "4",
                "--max-time", "7",
                TEST_URL,
            ],
            capture_output=True, text=True, timeout=10,
        )
        parts = res.stdout.strip().split()
        code = parts[0] if parts else "000"
        size = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        if code == "200" and size >= MIN_BYTES:
            ms = int((time.monotonic() - t0) * 1000)
            return {**info, "uri": uri, "ms": ms}
    except Exception:
        return None
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1)
            except Exception:
                proc.kill()
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except Exception:
                pass
    return None


def test_sb_item(entry):
    uri, info = entry
    port = get_free_port()
    cfg = {
        "log": {"level": "error"},
        "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": port}],
        "outbounds": [info["outbound"]],
    }
    tmp_path = None
    proc = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(cfg, tf)
            tmp_path = tf.name
        proc = subprocess.Popen(
            [SB_BIN, "run", "-c", tmp_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.55)
        if proc.poll() is not None:
            return None
        t0 = time.monotonic()
        res = subprocess.run(
            [
                "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                "--socks5-hostname", f"127.0.0.1:{port}",
                "--connect-timeout", "4",
                "--max-time", "7",
                SB_TEST_URL,
            ],
            capture_output=True, text=True, timeout=10,
        )
        code = res.stdout.strip()
        if code in ("200", "204"):
            ms = int((time.monotonic() - t0) * 1000)
            return {**info, "uri": uri, "ms": ms}
    except Exception:
        return None
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1)
            except Exception:
                proc.kill()
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except Exception:
                pass
    return None


# ---------- Country Detection ----------
def resolve_host(host):
    if is_ip(host):
        return host
    try:
        return socket.gethostbyname(host)
    except Exception:
        return None


def lookup_countries(items):
    host_to_ip = {}
    unique_hosts = list({x["address"] for x in items})
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        for h, ip in zip(unique_hosts, ex.map(resolve_host, unique_hosts)):
            if ip:
                host_to_ip[h] = ip

    unique_ips = list(set(host_to_ip.values()))
    ip_to_cc = {}
    for i in range(0, len(unique_ips), 100):
        chunk = unique_ips[i:i + 100]
        try:
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=query,countryCode,status",
                data=json.dumps(chunk).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "Mozilla/5.0"},
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            for row in data:
                if row.get("status") == "success" and row.get("countryCode"):
                    ip_to_cc[row["query"]] = row["countryCode"]
        except Exception:
            pass

    for x in items:
        ip = host_to_ip.get(x["address"], "")
        x["country"] = ip_to_cc.get(ip, "")


def relabel_uri(uri, label):
    low = uri.lower()
    if low.startswith("vmess://"):
        try:
            body = uri[8:].split("#", 1)[0]
            d = json.loads(b64decode_str(body))
            d["ps"] = label
            return "vmess://" + b64encode_str(json.dumps(d, ensure_ascii=False))
        except Exception:
            return uri
    base = uri.split("#", 1)[0]
    return base + "#" + urllib.parse.quote(label, safe=" |_-()")


# ---------- Layer 4: Cloudflare Clean-IP Rewriter ----------
def rewrite_cf_uri(uri, new_ip):
    low = uri.lower()
    if low.startswith("vless://") or low.startswith("trojan://"):
        u = urllib.parse.urlsplit(uri)
        old_host = u.hostname
        if not old_host or not u.port or not u.username:
            return None
        qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        if "sni" not in qs or not qs["sni"][0]:
            qs["sni"] = [old_host]
        if ("host" not in qs or not qs["host"][0]) and qs.get("type", [""])[0].lower() in ("ws", "httpupgrade", "xhttp"):
            qs["host"] = [old_host]
        new_query = urllib.parse.urlencode(qs, doseq=True)
        user_part = urllib.parse.qu