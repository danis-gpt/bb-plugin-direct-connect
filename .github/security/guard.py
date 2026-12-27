"""Read-only release checks. Never run code from a downloaded archive."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
CONFIG = json.loads((HERE / "policy.json").read_text())
ROOT = HERE.parent.parent
REPO = CONFIG["repository"]
NAME = REPO.split("/")[1].replace("bb-plugin-", "bb-")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
LIMIT = 12 * 1024 * 1024


def require(condition, label):
    if not condition:
        raise ValueError(label)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verify_zip(archive, version):
    """Reject unexpected files, duplicate paths and credentials before publication."""
    expected = set(CONFIG["files"])
    prefix = f"{NAME}-{version}/"
    with ZipFile(archive) as z:
        infos = z.infolist()
        require(len(infos) == len(expected), "Archive entry count changed")
        require(sum(i.file_size for i in infos) <= LIMIT, "Archive exceeds size limit")
        for entry in infos:
            path = entry.filename.removeprefix(prefix)
            require(entry.filename.startswith(prefix) and path in expected, "Unexpected ZIP entry")
            expected.remove(path)
            require(entry.external_attr >> 16 in (0o100644, 0o100755), "Invalid ZIP mode")
            content = z.read(entry)
            if re.search(
                rb"bbd[eh]_[\w-]{18,}|dc1\.[0-9a-f]{32}\.[\w-]{32,}|"
                rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY|/home/[^/ \n]+/\.(?:bb|ssh)/",
                content,
            ):
                raise ValueError("Unexpected private material in a ZIP entry")
            if path == "package.json":
                manifest = json.loads(content)
                require(manifest["version"] == version, "Archive version mismatch")
                require(manifest["name"] == REPO.split("/")[1], "Archive identity mismatch")
        require(not expected, "Missing files in ZIP")


def download(url, target):
    subprocess.run([
        "curl", "--fail", "--silent", "--show-error", "--location", "--proto", "=https",
        "--max-time", "45", "--retry", "2", "--max-filesize", str(LIMIT),
        "--output", str(target), url,
    ], check=True)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def published():
    """Pin original releases and require signed, immutable subsequent releases."""
    expected = dict(CONFIG["legacy"])
    current = json.loads((ROOT / "package.json").read_text())["version"]
    require(VERSION.fullmatch(current), "Invalid project version")
    for tag in git("tag", "--list", "v*").splitlines():
        if VERSION.fullmatch(tag[1:]):
            expected.setdefault(tag, None)
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        for tag, pin in expected.items():
            require(tag.startswith("v") and VERSION.fullmatch(tag[1:]), "Invalid release tag")
            commit = git("rev-parse", "refs/tags/" + tag + "^{commit}")
            if pin:
                require(commit == pin["commit"], "Legacy release commit changed")
            else:
                git("-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile=" +
                    str(HERE / "allowed_signers"), "verify-tag", tag)
                require(git("cat-file", "-t", "refs/tags/" + tag) == "tag", "Expected a signed tag")
            name = f"{NAME}-{tag[1:]}.zip"
            info = temp / "info.json"
            download(f"https://api.github.com/repos/{REPO}/releases/tags/{tag}", info)
            release = json.loads(info.read_bytes())
            require(release["tag_name"] == tag and not release["draft"], "Missing published release")
            require(pin or release.get("immutable"), "New release must be immutable")
            assets = {a["name"]: a["digest"] for a in release["assets"]}
            require(set(assets) == {name, name + ".sha256"}, "Unexpected release assets")
            for entry, digest in assets.items():
                path = temp / entry
                download(f"https://github.com/{REPO}/releases/download/{tag}/{entry}", path)
                require("sha256:" + sha(path.read_bytes()) == digest, "Asset digest mismatch")
            digest = sha((temp / name).read_bytes())
            require((temp / (name + ".sha256")).read_text() == f"{digest}  {name}\n",
                    "Invalid checksum sidecar")
            if pin:
                require(digest == pin["sha256"], "Legacy archive changed")
            else:
                message = git("for-each-ref", "--format=%(contents:body)", "refs/tags/" + tag)
                require(f"SHA256 {digest}  {name}" in message.splitlines(), "Unsigned ZIP digest")
            verify_zip(temp / name, tag[1:])
            print("Verified", tag, commit, digest)


def runtime():
    """Track public BB runtime advisories separately from plugin dependencies."""
    versions = json.loads((ROOT / "package.json").read_text())["engines"]["bb"].split(" || ")
    for ver in versions:
        require(VERSION.fullmatch(ver), "Review the BB version constraint")
        with tempfile.TemporaryDirectory() as work:
            subprocess.run(["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund",
                            "--registry=https://registry.npmjs.org", "--save-exact", "bb-app@" + ver],
                           cwd=work, check=True)
            # Lock-only resolution may omit bundled npm packages on a warm cache.
            # Inventory installed manifests, including npm's bundled components.
            modules = Path(work) / "node_modules"
            inventory = {}
            for manifest in modules.rglob("package.json"):
                parent = manifest.parent.parent
                if parent.name != "node_modules" and not (
                        parent.name.startswith("@") and parent.parent.name == "node_modules"):
                    continue
                package = json.loads(manifest.read_bytes())
                inventory.setdefault(package["name"], set()).add(package["version"])
            require(inventory.get("bb-app") == {ver}, "Wrong BB runtime")
            require(all(inventory.get(key) for key in ("npm", "tar", "promzard")),
                    "Missing bundled dependencies. Review inventory before continuing.")
            body = json.dumps({key: sorted(values) for key, values in inventory.items()}).encode()
            response = subprocess.run([
                "curl", "--fail", "--silent", "--show-error", "--max-time", "45", "--retry", "2",
                "--header", "Content-Type: application/json", "--data-binary", "@-",
                "https://registry.npmjs.org/-/npm/v1/security/advisories/bulk",
            ], input=body, stdout=subprocess.PIPE, check=True)
            report = json.loads(response.stdout)
            require(isinstance(report, dict) and set(report) <= inventory.keys(),
                    "Incomplete registry advisory check")
            alerts = {}
            for entries in report.values():
                for item in entries:
                    ref = item["url"].rsplit("/", 1)[-1]
                    require(re.fullmatch(r"GHSA-[a-z0-9-]+", ref), "Unknown advisory format")
                    alerts[ref] = item["severity"]
            print(f"BB {ver}: {len(inventory)} package names, {len(alerts)} advisories")
            if alerts:
                print(f"::warning::BB {ver} has {len(alerts)} upstream advisories. "
                      "Review the installed runtime before deployment.")
            new = sorted(key for key, level in alerts.items()
                         if level == "critical" or CONFIG["upstream"].get(key) != level)
            require(not new, "Review changed upstream advisories: " + ", ".join(new))


if __name__ == "__main__":
    os.chdir(ROOT)
    if sys.argv[1:] == ["built"]:
        ver = json.loads(Path("package.json").read_text())["version"]
        require(VERSION.fullmatch(ver), "Invalid version")
        path = ROOT / "artifacts" / f"{NAME}-{ver}.zip"
        verify_zip(path, ver)
        print("ZIP verified", path.name, sha(path.read_bytes()))
    elif sys.argv[1:] == ["published"]:
        published()
    elif sys.argv[1:] == ["runtime"]:
        runtime()
    else:
        raise SystemExit("Select built, published or runtime")
