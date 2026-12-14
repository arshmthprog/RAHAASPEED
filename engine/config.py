"""Global settings and file paths."""
import os
from pathlib import Path

APP, VERSION = "RAHAASPEED", "4.0.0"

ROOT = Path(os.environ.get("RAHAA_HOME") or Path(__file__).resolve().parent.parent)
DATA = ROOT / "data"
LINKS_FILE = DATA / "links.txt"            # your saved vless/vmess/trojan/ss links
SUBS_FILE = DATA / "subscriptions.txt"     # your saved subscription URLs
SUB_CACHE = DATA / "sub_cache.txt"         # last links fetched from subscriptions
SITES_FILE = DATA / "sites.txt"            # custom sites to test
SHARE_FILE = DATA / "share_links.txt"      # LAN links, ready to copy
STATS_FILE = DATA / "server_stats.json"    # health-score history
CLIENTS_FILE = DATA / "lan_clients.json"   # LAN devices and their UUIDs
PROXY_BACKUP = DATA / "proxy_backup.json"  # original system proxy settings
OUTAGE_LOG = DATA / "outages.log"
IP_LOG = DATA / "ip_changes.log"
XRAY_LOG = DATA / "xray.log"
DEVICES_FILE = DATA / "devices.json"         # last full LAN scan (names, MACs, vendors)
OUI_CACHE = DATA / "oui_cache.json"          # MAC vendor lookups
ROUTING_FILE = DATA / "routing.json"         # split tunneling: which sites use / skip the VPN
USAGE_FILE = DATA / "usage.json"             # daily data usage + per-app estimates
HISTORY_FILE = DATA / "history.csv"          # per-minute connection quality history
WAN_FILE = DATA / "wan.json"                 # links usable from outside your network (Reality)
KS_BACKUP = DATA / "killswitch_backup.json"  # firewall state to restore after a kill switch
ACCESS_LOG = DATA / "access.log"             # guard: domain names only, deleted on exit
NAMES_FILE = DATA / "device_names.json"      # names you gave devices + names learned from the portal
SETTINGS_FILE = DATA / "settings.json"       # saved app settings (xray path, ...)
SERVER_FILE = DATA / "server.json"          # volunteer server: keys, ports, users, Cloudflare
SERVER_LOG = DATA / "server_xray.log"

SOCKS_PORT, HTTP_PORT, API_PORT, LAN_PORT = 10808, 10809, 10085, 10810
PORTAL_PORT, LEAK_PORT = 8090, 8099  # link pages: 8090 = all devices, 8091+ = one page per managed user
TEST_URL = "https://www.gstatic.com/generate_204"
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=8000000"
SWITCH_INTERVAL = 300

DEFAULT_SITES = [
    ("YouTube", "https://www.youtube.com"),
    ("Google", "https://www.google.com"),
    ("GitHub", "https://github.com"),
    ("Telegram", "https://web.telegram.org"),
    ("Cloudflare", "https://www.cloudflare.com"),
    ("Instagram", "https://www.instagram.com"),
]


def ensure_data():
    DATA.mkdir(parents=True, exist_ok=True)
    headers = {
        LINKS_FILE: "# RAHAASPEED links database - one vless:// vmess:// trojan:// ss:// per line\n",
        SUBS_FILE: "# subscription URLs - one per line\n",
        SITES_FILE: "# custom sites to test, one per line: Name URL\n# Wikipedia https://www.wikipedia.org\n",
    }
    for path, header in headers.items():
        if not path.exists():
            path.write_text(header, encoding="utf-8")
    secure_files()


def get_setting(key, default=None):
    import json
    try:
        return json.loads(SETTINGS_FILE.read_text(encoding="utf-8")).get(key, default)
    except Exception:
        return default


def set_setting(key, value):
    import json
    try:
        data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
    except Exception:
        data = {}
    if value is None:
        data.pop(key, None)
    else:
        data[key] = value
    DATA.mkdir(parents=True, exist_ok=True)
    SETTINGS_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")
    lock_file(SETTINGS_FILE)


SECRET_FILES = ("SERVER_FILE", "CLIENTS_FILE", "WAN_FILE", "SETTINGS_FILE", "LINKS_FILE", "SUBS_FILE", "SUB_CACHE",
                "NAMES_FILE", "PROXY_BACKUP")


def lock_file(path):
    """Make one secret file readable by your account only (chmod 600)."""
    import os
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def secure_files():
    """Files with UUIDs, keys and tokens are readable by your account only; data/ itself is private (700)."""
    import os
    for name in SECRET_FILES:
        path = globals()[name]
        if path.exists():
            lock_file(path)
    try:
        os.chmod(DATA, 0o700)
    except OSError:
        pass
