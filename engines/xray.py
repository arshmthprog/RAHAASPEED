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

def stop():
    global proc, active
    if active:
        sysproxy.set_proxy(False)
        log("disconnected")
    if proc: proc.terminate(); proc.wait(5)
    proc = active = None

def connect(sid, lan_user="", lan_pass=""):
    global proc, active
    from panel.models import Server
    row = Server.objects.filter(id=sid).first()
    if not row: raise ValueError("server not found")
    if not XRAY.exists(): raise ValueError("install Xray first")
    lan = bool(lan_user and len(lan_pass) >= 8)
    listen = "0.0.0.0" if lan else "127.0.0.1"
    auth = {"accounts": [{"user": lan_user, "pass": lan_pass}]} if lan else {}
    cfg = {"log": {"loglevel": "warning"}, "outbounds": [parse(row.link)[3]], "inbounds": [
        {"listen": listen, "port": SOCKS, "protocol": "socks", "settings": {"udp": True, **auth, **({"auth": "password"} if lan else {})}},
        {"listen": listen, "port": HTTP, "protocol": "http", "settings": auth}]}
    routed(cfg)
    cfg.update({"stats": {}, "api": {"tag": "api", "listen": API, "services": ["StatsService"]},
                "policy": {"system": {"statsOutboundUplink": True, "statsOutboundDownlink": True}}})
    path = HOME / "config.json"
    path.write_text(json.dumps(cfg)); path.chmod(0o600)
    subprocess.run([XRAY, "run", "-test", "-c", path], check=True, capture_output=True)
    stop()
    proc = subprocess.Popen([XRAY, "run", "-c", path])
    time.sleep(1)
    if proc.poll() is not None:
        proc = None
        raise ValueError("Xray exited; is the port already in use?")
    active = sid
    global since
    since = time.time()
    log("connected: " + row.name)
    sysproxy.set_proxy(True)

def best(near=None):
    from panel.models import Server
    rows = list(Server.objects.exclude(score=None).order_by("score"))
    if near and rows:
        def gap(r):
            try: return abs(int(ipaddress.ip_address(socket.gethostbyname(r.host))) - near)
            except Exception: return 2**32
        return min(rows, key=gap)
    return rows[0] if rows else None

def watchdog():
    """Reconnect when the active server dies. LAN sharing is not restored automatically."""
    while True:
        time.sleep(30)
        try:
            if not active: continue
            from panel.models import Server
            r = Server.objects.get(id=active)
            if proc.poll() is None and score(r.host, r.port, 3) is not None: continue
            near = int(ipaddress.ip_address(socket.gethostbyname(r.host))) if mode == "fixed" else None
            test_all()
            log("server failed: " + r.name)
            pick = best(near)
            if pick: connect(pick.id)
        except Exception as e:
            print("watchdog:", type(e).__name__)
