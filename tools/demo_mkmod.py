import sys, zipfile, os

src, dst = sys.argv[1], sys.argv[2]
KEEP_META_MANIFEST = False
marker = b"siglab-demo-modification\n"

def is_sig_meta(name: str) -> bool:
    if not name.startswith("META-INF/") or name.endswith("/"):
        return False
    base = name[len("META-INF/"):]
    if "/" in base:
        return False
    up = base.upper()
    return up == "MANIFEST.MF" or up.endswith((".SF", ".RSA", ".DSA", ".EC"))

dropped = []
with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w") as zout:
    for info in zin.infolist():
        if is_sig_meta(info.filename) and not KEEP_META_MANIFEST:
            dropped.append(info.filename)
            continue
        data = zin.read(info.filename)
        zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
        zi.compress_type = info.compress_type if info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) else zipfile.ZIP_DEFLATED
        zi.external_attr = info.external_attr
        zout.writestr(zi, data)
    zout.writestr("assets/__siglab_marker.txt", marker)
print("dropped:", dropped)
print("wrote", dst, os.path.getsize(dst))
