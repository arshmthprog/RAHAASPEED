"""Point the GNOME-compatible system proxy at RahaSpeed. Returns False where that is not available."""
import os, shutil, subprocess

def set_proxy(on, http=10809, socks=10808):
    if not shutil.which("gsettings"): return False
    env = {**os.environ, "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{os.getuid()}/bus"}
    base = "org.gnome.system.proxy"
    cmds = [[base, "mode", "manual" if on else "none"]]
    if on:
        for kind, port in (("http", http), ("https", http), ("socks", socks)):
            cmds += [[f"{base}.{kind}", "host", "127.0.0.1"], [f"{base}.{kind}", "port", str(port)]]
    try:
        return all(subprocess.run(["gsettings", "set", *c], env=env, capture_output=True, timeout=5).returncode == 0 for c in cmds)
    except (OSError, subprocess.TimeoutExpired):
        return False
