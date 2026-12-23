import base64
import concurrent.futures
import html
import json
import os
import re
import socket
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request

CHANNELS = [
    "v2rayngvpn",
    "FreakConfig",
    "free_vpn02",
    "VPNBaz",
    "FarazV2ray",
    "Artemisvpn1",
    "v2raybaaz",
    "proxy_kafee",
    "ex_proxies",
    "v2rayvpno",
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

XRAY_BIN = "./xray"
TEST_URL = "https://www.gstatic.com/generate_204"
MAX_TEST = 450
MAX_WORKERS = 16

PATTERN = re.compile(
    r'(?:vless|vmess|trojan|ss)://[^\s<>"\'`]+',
    re.IGNORECASE,
)

SS_CIPHERS = {
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "none",
    "plain",
}


def b64decode_str(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * ((4 - len(s) % 4) % 4)
    return base64.b64decode(s).decode("utf-8", errors="ignore")


def get_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def build_stream(net, security, sni, fp, alpn, pbk, sid, spx, host, path, header_type, service_name, mode, address):
    net = (net or "tcp").lower()
    if net == "splithttp":
        net = "xhttp"
    security = (security or "none").lower()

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
    elif security == "reality":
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
    else:
        stream["security"] = "none"

    if net == "ws":
        ws = {"path": path or "/"}
        if host:
            ws["headers"] = {"Host": host}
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


def parse_uri(uri):
    try:
        low = uri.lower()
        if low.startswith("vless://"):
            u = urllib.parse.urlsplit(uri)
            if not u.hostname or not u.port or not u.username:
                return None
            qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
            q = lambda k, d="": qs.get(k, [d])[0]
            user = {
                "id": urllib.parse.unquote(u.username),
                "encryption": q("encryption", "none") or "none",
            }
            if q("flow"):
                user["flow"] = q("flow")
            stream = build_stream(
                q("type", "tcp"), q("security", "none"), q("sni"), q("fp"), q("alpn"),
                q("pbk"), q("sid"), q("spx"), q("host"), q("path"),
                q("headerType"), q("serviceName"), q("mode"), u.hostname,
            )
            if not stream:
                return None
            return {
                "protocol": "vless",
                "settings": {"vnext": [{"address": u.hostname, "port": u.port, "users": [user]}]},
                "streamSettings": stream,
            }

        if low.startswith("trojan://"):
            u = urllib.parse.urlsplit(uri)
            if not u.hostname or not u.port or not u.username:
                return None
            qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)
            q = lambda k, d="": qs.get(k, [d])[0]
            stream = build_stream(
                q("type", "tcp"), q("security", "tls"), q("sni"), q("fp"), q("alpn"),
                q("pbk"), q("sid"), q("spx"), q("host"), q("path"),
                q("headerType"), q("serviceName"), q("mode"), u.hostname,
            )
            if not stream:
                return None
            return {
                "protocol": "trojan",
                "settings": {
                    "servers": [{
                        "address": u.hostname,
                        "port": u.port,
                        "password": urllib.parse.unquote(u.username),
                    }]
                },
                "streamSettings": stream,
            }

        if low.startswith("vmess://"):
            body = uri[8:].split("#", 1)[0]
            d = json.loads(b64decode_str(body))
            host_addr = str(d.get("add", "")).strip()
            port = int(d.get("port", 0))
            uid = str(d.get("id", "")).strip()
            if not host_addr or not port or not uid:
                return None
            stream = build_stream(
                d.get("net", "tcp"), d.get("tls", ""), d.get("sni", ""), d.get("fp", ""),
                d.get("alpn", ""), "", "", "", d.get("host", ""), d.get("path", ""),
                d.get("type", ""), d.get("path", ""), "", host_addr,
            )
            if not stream:
                return None
            return {
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": host_addr,
                        "port": port,
                        "users": [{
                            "id": uid,
                            "alterId": int(d.get("aid") or 0),
                            "security": d.get("scy") or "auto",
                        }],
                    }]
                },
                "streamSettings": stream,
            }

        if low.startswith("ss://"):
            body = uri[5:].split("#", 1)[0]
            if "?" in body:
                return None  # skip plugin-based ss links
            if "@" in body:
                userinfo, hostport = body.rsplit("@", 1)
                userinfo = urllib.parse.unquote(userinfo)
                if ":" not in userinfo:
                    userinfo = b64decode_str(userinfo)
            else:
                decoded = b64decode_str(body)
                if "@" not in decoded:
                    return None
                userinfo, hostport = decoded.rsplit("@", 1)
            if ":" not in userinfo:
                return None
            method, password = userinfo.split(":", 1)
            method = method.strip().lower()
            if method not in SS_CIPHERS:
                return None
            hp = urllib.parse.urlsplit(f"//{hostport}")
            if not hp.hostname or not hp.port:
                return None
            return {
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [{
                        "address": hp.hostname,
                        "port": hp.port,
                        "method": method,
                        "password": password,
                    }]
                },
            }
    except Exception:
        return None
    return None


def test_config(uri):
    outbound = parse_uri(uri)
    if not outbound:
        return None
    port = get_free_port()
    cfg = {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"udp": False}}],
        "outbounds": [outbound],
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
                "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                "--socks5-hostname", f"127.0.0.1:{port}",
                "--connect-timeout", "4",
                "--max-time", "6",
                TEST_URL,
            ],
            capture_output=True,
            text=True,
            timeout=8,
        )
        code = res.stdout.strip()
        if code in ("200", "204"):
            latency = int((time.monotonic() - t0) * 1000)
            return (latency, uri)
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


def main():
    if not os.path.exists(XRAY_BIN):
        raise RuntimeError("xray binary not found!")

    found = {}
    for ch in CHANNELS:
        url = f"https://t.me/s/{ch}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                raw = resp.read().decode("utf-8", errors="ignore")
            text = html.unescape(re.sub(r"<[^>]+>", "\n", raw))
            matches = PATTERN.findall(text)
            before = len(found)
            for m in matches:
                found[m.strip()] = True
            print(f"@{ch}: {len(matches)} found ({len(found) - before} new)")
        except Exception as e:
            print(f"@{ch}: error ({e})")

    candidates = list(found.keys())[:MAX_TEST]
    print(f"\nTesting {len(candidates)} unique configs with Xray...")

    working = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        for result in ex.map(test_config, candidates):
            if result is not None:
                working.append(result)

    working.sort(key=lambda x: x[0])
    print(f"Working configs: {len(working)} / {len(candidates)}")

    with open("configs.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(uri for _, uri in working) + ("\n" if working else ""))

    if working:
        print(f"Fastest: {working[0][0]} ms | Slowest: {working[-1][0]} ms")


if __name__ == "__main__":
    main()