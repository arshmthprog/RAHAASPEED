"""Install Xray from a local file: stage and inspect first, run only after the user confirms."""
import hashlib, io, platform, tarfile, zipfile
from engines import xray

WANTED = ("xray", "geoip.dat", "geosite.dat")
ARCH = {"x86_64": 62, "aarch64": 183, "armv7l": 40}
staged = {}

def members(data):
    """Read only known file names into memory; archive paths are never written to disk."""
    if data.startswith(b"\x7fELF"): return {"xray": data}
    limit = 120_000_000
    if data.startswith(b"PK"):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            return {i.filename: z.read(i) for i in z.infolist() if i.filename in WANTED and i.file_size < limit}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
        return {m.name: t.extractfile(m).read() for m in t.getmembers() if m.isfile() and m.name in WANTED and m.size < limit}

def stage(upload, expected=""):
    staged.clear()
    if upload.size > 100_000_000: raise ValueError("file is too large")
    data = upload.read()
    digest = hashlib.sha256(data).hexdigest()
    if expected.strip() and expected.strip().lower() != digest: raise ValueError("SHA-256 does not match")
    try: files = members(data)
    except Exception: raise ValueError("not a valid ZIP, TAR.GZ or Xray binary")
    head = files.get("xray", b"")[:20]
    if not head.startswith(b"\x7fELF"): raise ValueError("no Linux xray executable in this file")
    if int.from_bytes(head[18:20], "little") != ARCH.get(platform.machine()): raise ValueError("wrong CPU architecture")
    staged.update(files=files, name=upload.name, size=upload.size, sha=digest, verified=bool(expected.strip()))

def install():
    if not staged: raise ValueError("choose a file first")
    for name, data in staged["files"].items():
        (xray.HOME / (name + ".new")).write_bytes(data)
    new = xray.HOME / "xray.new"
    new.chmod(0o700)
    try:
        ok = xray.subprocess.run([new, "version"], capture_output=True, timeout=10).stdout.startswith(b"Xray")
    except (OSError, xray.subprocess.TimeoutExpired):
        ok = False
    if not ok:
        for name in staged["files"]: (xray.HOME / (name + ".new")).unlink(missing_ok=True)
        staged.clear()
        raise ValueError("the file did not run as Xray; the current version was kept")
    if xray.XRAY.exists(): xray.XRAY.replace(xray.HOME / "xray.previous")
    for name in staged["files"]: (xray.HOME / (name + ".new")).replace(xray.HOME / name)
    xray.log(f"installed Xray from file, sha256 {staged['sha'][:16]}")
    staged.clear()
