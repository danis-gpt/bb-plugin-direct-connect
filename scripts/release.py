#!/usr/bin/env python3
"""Build the public ZIP from an explicit file list, without tenant settings."""
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parent.parent
os.chdir(ROOT)
FILES = """
README.md README.ru.md LICENSE PLUGIN_OVERVIEW.md PLAN.md VERIFICATION.md package.json .gitignore
src/gateway.js src/grants.js src/policy.js src/server.js
scripts/setup.mjs scripts/check-public.mjs scripts/test-bb.sh scripts/release.py
deploy/nginx.conf
test/authorization.test.js test/gateway.test.js test/integration.mjs
dist/package.json dist/server.js dist/server.js.map dist/server.meta.json
""".split()
version = json.loads(Path("package.json").read_text())["version"]
if not re.fullmatch(r"\d+\.\d+\.\d+", version):
    raise ValueError("Invalid release version")
name = "bb-direct-connect-" + version
subprocess.run(["npm", "test"], check=True)
subprocess.run([os.getenv("BB_BIN", "bb"), "plugin", "build", "."], check=True)
meta = json.loads(Path("dist/server.meta.json").read_text())
if (meta["pluginId"], meta["pluginVersion"]) != ("direct-connect", version):
    raise ValueError("Build metadata mismatch")
output = Path("artifacts")
output.mkdir(exist_ok=True)
archive = output / (name + ".zip")
temporary = archive.with_suffix(".tmp")
try:
    with ZipFile(temporary, "w") as packed:
        for filename in sorted(FILES):
            path = Path(filename)
            if path.resolve() != ROOT / path or not path.is_file():
                raise ValueError("Unsafe or missing file " + filename)
            data = path.read_bytes()
            if re.search(rb"bbd[eh]_[a-zA-Z0-9_-]{24}|dc1\.[0-9a-f]{32}\.|-----BEGIN [\w ]*PRIVATE KEY|/home/[^/]+/\.bb/", data):
                raise ValueError("Unexpected credential or local path in " + filename)
            entry = ZipInfo(name + "/" + filename)
            entry.create_system = 3
            entry.external_attr = (0o100755 if filename.endswith((".sh", ".py")) else 0o100644) << 16
            packed.writestr(entry, data, compress_type=ZIP_DEFLATED, compresslevel=9)
    temporary.replace(archive)
finally:
    temporary.unlink(missing_ok=True)
digest = hashlib.sha256(archive.read_bytes()).hexdigest()
archive.with_suffix(".zip.sha256").write_text(f"{digest}  {archive.name}\n")
print(archive, digest)
