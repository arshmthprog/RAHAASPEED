"""Link parsing, scoring, Xray config and engine control."""
import base64, hashlib, io, ipaddress, json, os, platform, socket, statistics, subprocess, time, zipfile
from pathlib import Path
from urllib.parse import urlsplit, parse_qs, unquote
import threading
from urllib.request import Request, urlopen, build_opener, ProxyHandler
from engines import sysproxy

HOME = Path.home() / ".local/share/rahaaspeed"
HOME.mkdir(parents=True, exist_ok=True, mode=0o700)
XRAY = HOME / "xray"
SOCKS, HTTP = 10808, 10809
proc, active, mode = None, None, "fast"
API, since = "127.0.0.1:10086", 0

def b64(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode()

def parse(link):
    """Return (name, host, port, outbound). Raises ValueError on unsupported links."""
    scheme = link.split("://")[0]
    if scheme == "vmess":
        j = json.loads(b64(link[8:]))
        name, host, port = j.get("ps", ""), j["add"], int(j["port"])
        q = {"type": j.get("net", "tcp"), "security": j.get("tls", ""), "path": j.get("path", ""), "host": j.get("host", ""), "sni": j.get("sni", "")}
        settings = {"vnext": [{"address": host, "port": port, "users": [{"id": j["id"], "security": j.get("scy", "auto")}]}]}
        proto = "vmess"
    else:
        if scheme == "ss" and "@" not in link:
            body, _, tag = link[5:].partition("#")
            link = "ss://" + b64(body) + "#" + tag
        u = urlsplit(link)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        name, host, port, user = unquote(u.fragment), u.hostname, u.port, unquote(u.username or "")
        if scheme == "vless":
            proto = "vless"
            settings = {"vnext": [{"address": host, "port": port, "users": [{"id": user, "encryption": q.get("encryption", "none"), "flow": q.get("flow", "")}]}]}
        elif scheme == "trojan":
            proto = "trojan"
            q.setdefault("security", "tls")
            settings = {"servers": [{"address": host, "port": port, "password": user}]}
        elif scheme == "ss":
            proto = "shadowsocks"
            if "plugin" in q: raise ValueError("ss plugins are not supported")
            method, pw = (user, unquote(u.password)) if u.password else b64(user).split(":", 1)
            settings = {"servers": [{"address": host, "port": port, "method": method, "password": pw}]}
        else:
            if scheme not in ("socks", "socks5"): raise ValueError("unsupported link")
            proto = "socks"
            server = {"address": host, "port": port}
            if u.password: server["users"] = [{"user": user, "pass": unquote(u.password)}]
            settings = {"servers": [server]}
    if not host or not port: raise ValueError("missing host or port")
    net, sec = q.get("type", "tcp"), q.get("security") or "none"
    if net not in ("tcp", "ws", "grpc", "xhttp", "httpupgrade"): raise ValueError("unsupported transport: " + net)
    st = {"network": net, "security": sec}
    sni = q.get("sni") or q.get("host") or host
    if sec == "tls": st["tlsSettings"] = {"serverName": sni, "fingerprint": q.get("fp", "chrome")}
    if sec == "reality": st["realitySettings"] = {"serverName": sni, "fingerprint": q.get("fp", "chrome"), "publicKey": q.get("pbk", ""), "shortId": q.get("sid", ""), "spiderX": q.get("spx", "")}
    if net == "ws": st["wsSettings"] = {"path": q.get("path") or "/", "headers": {"Host": q["host"]} if q.get("host") else {}}
    if net in ("xhttp", "httpupgrade"):
        st[net + "Settings"] = {"path": q.get("path") or "/", "host": q.get("host", ""), **({"mode": q["mode"]} if net == "xhttp" and q.get("mode") else {})}
    if net == "tcp" and q.get("headerType") == "http":
        st["tcpSettings"] = {"header": {"type": "http", "request": {"path": [q.get("path") or "/"], "headers": {"Host": [q.get("host") or host]}}}}
    if q.get("alpn") and sec == "tls": st["tlsSettings"]["alpn"] = q["alpn"].split(",")
    if net == "grpc": st["grpcSettings"] = {"serviceName": q.get("serviceName") or q.get("path", "")}
    return name or host, host, port, {"tag": "proxy", "protocol": proto, "settings": settings, "streamSettings": st}

def add(text):
    text, source, n = text.strip(), "", 0
    if text.startswith("https://"):
        with urlopen(Request(text, headers={"User-Agent": "v2rayNG"}), timeout=20) as r:
            raw, info = r.read(2_000_000).decode(), r.headers.get("subscription-userinfo", "")
        source = text
        i = dict(p.strip().split("=", 1) for p in info.split(";") if "=" in p)
        num = lambda k: int(float(i.get(k) or 0))
        from panel.models import Subscription
        Subscription.objects.update_or_create(url=source, defaults={"used": num("upload") + num("download"), "total": num("total"), "expire": num("expire")})
        text = raw if "://" in raw else b64("".join(raw.split()))
    for line in text.split():
        try: name, host, port, _ = parse(line)
        except Exception: continue
        from panel.models import Server
        n += Server.objects.get_or_create(link=line, defaults={"name": name[:200], "host": host, "port": port, "sub": source})[1]
    return n

def score(host, port, tries=5):
    """TCP connect latency, jitter and failure rate. Lower is better; None means dead."""
    times = []
    for _ in range(tries):
        t = time.monotonic()
        try:
            socket.create_connection((host, port), 2).close()
            times.append((time.monotonic() - t) * 1000)
        except OSError:
            pass
    if not times: return None
    return round(statistics.median(times) + 2 * statistics.pstdev(times) + 1000 * (1 - len(times) / tries), 1)

def test_all():
    from panel.models import Server
    for r in Server.objects.all():
        Server.objects.filter(id=r.id).update(score=score(r.host, r.port))
