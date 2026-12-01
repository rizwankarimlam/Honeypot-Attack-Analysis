"""
download_cyberlab.py - downloads 14 days (2019-06-01 .. 2019-06-14) of the public CyberLab Cowrie dataset
(Zenodo record 3687527, CC BY 4.0) and verifies every file.  Works on Windows, Linux, Mac. No extra packages.

Run:   python download_cyberlab.py
Files go to the folder  cyberlab_data/   (total about 95 MB).
Safe to re-run: files that are already complete and correct are skipped.
"""
import hashlib, gzip, os, sys, time, urllib.request

# MD5 values published on the Zenodo record page
MD5 = {
 "2019-06-01": "23e46d617be88861c9e55b0a961abdfc", "2019-06-02": "4419cffa32ecd3b5096d1a3281af826e",
 "2019-06-03": "61f987518b070f5f48fed22a61ecb094", "2019-06-04": "c93d7251cdad452ffc54b3c50d80f5b1",
 "2019-06-05": "5d9938e0a0000b232a8828615b9c8f9a", "2019-06-06": "e553d0bf26e5fb1924b6fc1c07c81640",
 "2019-06-07": "65b0b0c5642a517eb8ac8b3d19a6cb73", "2019-06-08": "38d5cc079b1d22f015c88c461429766a",
 "2019-06-09": "024f85be5730af0872cfc68568407c5e", "2019-06-10": "75c1f128f597eefc45779da935fcd40a",
 "2019-06-11": "94a031137d2ead2826a6e439f5f03b03", "2019-06-12": "836ace463d11ced5ba6fe5d13d8750e2",
 "2019-06-13": "dbb521f58736f60017168db17050eef5", "2019-06-14": "f89b60d332d9fb19705d12615fd406fc",
}
OUT = "cyberlab_data"; os.makedirs(OUT, exist_ok=True)

def md5(path):
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""): h.update(chunk)
    return h.hexdigest()

def gzip_ok(path):
    try:
        with gzip.open(path, "rb") as f:
            while f.read(1 << 22): pass
        return True
    except Exception:
        return False

rows = []
for day, want in MD5.items():
    path = os.path.join(OUT, f"cyberlab_{day}.json.gz")
    if os.path.exists(path) and md5(path) == want:
        rows.append((day, "already OK", os.path.getsize(path))); print(day, "already downloaded and verified"); continue
    url = f"https://zenodo.org/records/3687527/files/cyberlab_{day}.json.gz?download=1"
    for attempt in range(1, 4):
        try:
            print(f"{day}: downloading (try {attempt}) ...", flush=True)
            urllib.request.urlretrieve(url, path)
            break
        except Exception as e:
            print("   error:", e); time.sleep(3)
    if not os.path.exists(path): rows.append((day, "DOWNLOAD FAILED", 0)); continue
    ok_md5 = md5(path) == want; ok_gz = gzip_ok(path)
    status = "OK" if (ok_md5 and ok_gz) else f"PROBLEM (md5 match={ok_md5}, gzip ok={ok_gz})"
    rows.append((day, status, os.path.getsize(path))); print("   ->", status)

print("\n==== SUMMARY ====")
for d, s, size in rows: print(f"{d}  {s:40s} {size/1e6:6.1f} MB")
bad = [r for r in rows if r[1] not in ("OK", "already OK")]
print("\nAll 14 files verified!" if not bad else f"\n{len(bad)} file(s) have problems - run the script again; if it persists send me this summary.")
