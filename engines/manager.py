"""Engine registry. A new engine only needs a class with this interface."""
import json, shutil, subprocess
from urllib.request import urlopen
from engines import xray

class Engine:
    name, repo, managed = "", "", False
    def path(self): return shutil.which(self.name)
    def version(self):
        p = self.path()
        if not p: return ""
        out = subprocess.run([p, "--version" if self.name == "aria2c" else "version"], capture_output=True, text=True, timeout=5).stdout
        return next((w for w in out.split() if w[:1].isdigit()), "")
    def latest(self):
        with urlopen(f"https://api.github.com/repos/{self.repo}/releases/latest", timeout=10) as r:
            return json.load(r)["tag_name"].lstrip("v").removeprefix("release-")

class Xray(Engine):
    name, repo, managed = "xray", "XTLS/Xray-core", True
    def path(self): return str(xray.XRAY) if xray.XRAY.exists() else None

class Aria2(Engine):
    name, repo = "aria2c", "aria2/aria2"

ENGINES = [Xray(), Aria2()]

def status():
    return [{"name": e.name, "version": e.version(), "managed": e.managed} for e in ENGINES]

def check_updates():
    return " | ".join(f"{e.name}: {e.version() or '-'} / {e.latest()}" for e in ENGINES)
