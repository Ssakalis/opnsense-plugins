#!/usr/bin/env python3
"""Build a channel, sign its pkg catalogue, verify it, and opt in on CE 26.7.

Use separate trust domains for build, sign, promote and enable. The signing
and origin hosts use an administrator-installed copy of this program.
"""
# SPDX-License-Identifier: BSD-2-Clause
import argparse
import contextlib
import fcntl
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

FRAMEWORK = "79dbe8caaa0445850861a360923566638a10ec7f"
# On retirement, review and add the exact previous pin here. Never use this
# set for a new build, an unsigned input or a new candidate.
HISTORICAL_FRAMEWORKS = frozenset()
CE = "26.7"
ARCH = "amd64"
ABI = "FreeBSD:15:amd64"
# Keep each reviewed Pages target here when advancing CE. Never derive paths
# from publisher-controlled manifests or copy a historical package feed.
HISTORY_PLATFORMS = {("26.7", "amd64"): "FreeBSD:15:amd64"}
PACKAGE = "os-mullvad-rotator"
PQ = "mullvad-rotator-pq"
PQ_FILES = {"/usr/local/libexec/" + PQ: 0o755, "/usr/local/share/doc/" + PQ + "/NOTICES.txt": 0o644}
SOURCE = "security/mullvad-rotator"
CHANNELS = ("stable", "development")
NAME = "SsakalisPlugins"
PKG = "/usr/local/sbin/pkg"
CONFIG = Path("/usr/local/etc/pkg/repos") / (NAME + ".conf")
KEYS = Path("/usr/local/etc/pkg/keys")
HEX = r"[0-9a-f]{64}"
REV = r"[0-9a-f]{40}"
META = "release.json"
SIG = "release.sig"
PUB = "public.pem"
MAX_FILE = 16 * 1024 * 1024
# Flat feeds support transfer via CI artifact storage without any symlinks.
CATALOG = re.compile(r"(?:meta|packagesite|data|digests)\.(?:pkg|txz)|meta|meta\.conf")
FILENAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,100}")
PATH = "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def run(*args, binary=False, env=None, cwd=None, timeout=180):
    """Fixed argv. Never forward runner credentials or native package overrides."""
    proc = subprocess.run(args, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True,
                          env={"PATH": PATH, "LC_ALL": "C", **(env or {})}, timeout=timeout)
    if proc.returncode:
        # Keep attacker-controlled strings from package metadata out of CI logs.
        raise ValueError(f"{Path(args[0]).name} {args[1]} failed ({proc.returncode})")
    return proc.stdout if binary else proc.stdout.decode().strip()


def require_platform(appliance=False, removing=False):
    if removing:
        require(platform.system() == "FreeBSD" and os.geteuid() == 0, "Requires FreeBSD root")
        return
    require(platform.system() == "FreeBSD" and platform.machine() == ARCH
            and platform.release().startswith("15."), "Requires FreeBSD 15 amd64")
    if appliance:
        require(os.geteuid() == 0, "Requires root on an isolated OPNsense system")
        require(run("/usr/local/sbin/opnsense-version", "-a") == CE, "Wrong OPNsense ABI")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(manifest):
    return (json.dumps(manifest, separators=(",", ":"), sort_keys=True) + "\n").encode()


def read(path, limit=MAX_FILE):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as fp:
        info = os.fstat(fp.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "Not a bounded regular file")
        data = fp.read(limit + 1)
        require(len(data) == info.st_size, "File changed during read")
        return data


def absolute(path):
    require(path.is_absolute() and path.resolve() == path and not path.is_symlink(),
            "Use an absolute, canonical path without symlinks")
    return path


def key_path(variable):
    key = absolute(Path(os.environ.get(variable, "")))
    info = key.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.geteuid())
            and not info.st_mode & 0o022, "Untrusted key file")
    if variable == "REPO_SIGNING_KEY":
        require(not info.st_mode & 0o077 and info.st_nlink == 1, "Signing key requires 0400 or 0600")
    return key


def public_bytes(key, *, signature=None):
    data = read(key, 16384)
    canonical = run("openssl", "rsa", "-pubin", "-in", key, "-pubout", binary=True)
    require(data == canonical, "Expected canonical RSA public PEM")
    modulus = run("openssl", "rsa", "-pubin", "-in", key, "-modulus", "-noout")
    bits = int(modulus.partition("=")[2], 16).bit_length()
    require(bits >= 3072, "RSA key too short")
    if signature is not None:
        # Some OpenSSL versions ignore trailing bytes when verifying an RSA signature.
        require(len(read(signature, 16384)) == (bits + 7) // 8, "Unexpected signature size")
    return data


def sign_manifest(directory, key):
    run("openssl", "dgst", "-sha256", "-sign", key, "-out", directory / SIG, directory / META)


def inventory(directory):
    require(directory.is_dir() and not directory.is_symlink(), "Invalid artifact directory")
    result = {}
    for file in directory.iterdir():
        require(len(result) < 20 and FILENAME.fullmatch(file.name)
                and stat.S_ISREG(file.lstat().st_mode), "Unexpected artifact entry")
        result[file.name] = sha(read(file))
    return result


@contextlib.contextmanager
def output_dir(path):
    absolute(path)
    require(not path.exists(), "Use a fresh output directory")
    with tempfile.TemporaryDirectory(prefix=".prepare-", dir=path.parent) as tmp:
        stage = Path(tmp) / "feed"
        stage.mkdir()
        yield stage
        require(not path.exists(), "Another release won the race")
        stage.rename(path)


def version_key(version):
    """FreeBSD pkg order restricted to the two formats this project emits."""
    parts = isinstance(version, str) and re.fullmatch(
        r"([0-9]{1,5})\.([0-9]{1,5})\.([0-9]{1,5})(?:\.a([1-9][0-9]{8,9}))?", version)
    require(parts, "Unsupported package version")
    # pkg sorts an alpha before its release. Revisions and epochs are not in our grammar.
    return int(parts[1]), int(parts[2]), int(parts[3]), parts[4] is None, int(parts[4] or 0)


def advances(previous, candidate):
    """Compare two already authenticated, canonical manifests including file hashes."""
    if previous is None:
        return True
    require(all(previous[k] == candidate[k] for k in ("channel", "ce", "abi", "package")),
            "Cannot compare different package channels or platforms")
    if encode(previous) == encode(candidate):
        return False
    require(version_key(previous["version"]) < version_key(candidate["version"]),
            "Only strictly newer versions or identical signed manifests are allowed")
    return True


def identity(channel, version, commit, tree, *, companion=False):
    stable = version_key(version)[3]
    require(channel in CHANNELS and (channel == "stable") == stable,
            "Wrong package version for channel")
    require(re.fullmatch(REV, commit) and re.fullmatch(REV, tree), "Expected full git identities")
    return dict(schema=2 if companion else 1, framework=FRAMEWORK, channel=channel, package=PACKAGE,
                version=version, commit=commit, tree=tree, ce=CE, abi=ABI)


def packages(release):
    # Schema 1 is the previously signed plugin-only format.
    return (PACKAGE, PQ) if release["schema"] == 2 else (PACKAGE,)


def filename(release, name=PACKAGE):
    return f"{name}-{release['version']}.pkg"


def signed_identity(parsed, channel, commit, *, history=False, current_platform=True):
    """Constrain parsed metadata. Callers must still authenticate signature and inventory."""
    expected = identity(channel, parsed["version"], commit, parsed["tree"], companion=parsed["schema"] == 2)
    if history and parsed["framework"] in HISTORICAL_FRAMEWORKS:
        expected["framework"] = parsed["framework"]
    if not current_platform:
        # GitHub release tags omit the platform. Only authenticated records
        # may establish that this release belongs to a different feed.
        require(history and re.fullmatch(r"[0-9]{2}\.[0-9]{1,2}", parsed["ce"])
                and re.fullmatch(r"FreeBSD:[0-9]+:[a-z0-9_-]+", parsed["abi"]),
                "Invalid signed platform")
        expected.update(ce=parsed["ce"], abi=parsed["abi"])
    return expected


def validate(directory, channel, commit, *, digest=None, public=None, history=False):
    """Bind the entire artifact set to either its build digest or pinned release key."""
    files = inventory(directory)
    raw = read(directory / META, 65536)
    files.pop(META)
    if public is None:
        require(digest == sha(raw), "Build manifest digest mismatch")
    else:
        require(SIG in files and files.get(PUB) == sha(public_bytes(public, signature=directory / SIG)),
                "Untrusted public key")
        run("openssl", "dgst", "-sha256", "-verify", public, "-signature", directory / SIG,
            directory / META)
        files.pop(SIG)
    parsed = json.loads(raw)
    require(not history or public is not None, "Unsigned history")
    expected = signed_identity(parsed, channel, commit, history=history, current_platform=not history)
    required = {filename(expected, name) for name in packages(expected)}
    require(required <= files.keys(), "Missing package")
    others = files.keys() - required
    if public is None:
        require(not others, "Unexpected unsigned file")
    else:
        require("meta.conf" in others and ("data.pkg" in others or "packagesite.pkg" in others)
                and all(CATALOG.fullmatch(f) for f in others - {PUB}), "Unexpected signed catalogue")
    require(encode(dict(expected, files=files)) == raw, "Release metadata or file hash mismatch")
    return expected


def check_package(directory, release):
    check_identity(directory / filename(release), release, PACKAGE)
    if PQ in packages(release):
        check_pq_package(directory / filename(release, PQ), release)


def check_identity(package, release, name):
    actual = run(PKG, "query", "-F", package, "%n|%v|%q|%o")
    require(actual == info_line(release, name), "Package origin, name, version or ABI mismatch")
    rows = run(PKG, "query", "-F", package, "%At=%Av").splitlines()
    annotations = dict(row.split("=", 1) for row in rows)
    require(len(rows) == len(annotations) and product(release, name).items() <= annotations.items(),
            "OPNsense annotations mismatch")


def product(release, name):
    return dict(product_abi=CE, product_arch=ARCH, product_id=name, product_version=release["version"],
                product_hash=release["commit"], product_tree=release["tree"])


def check_pq_package(package, release):
    check_identity(package, release, PQ)
    check_pq_archive(package, release)


def check_pq_archive(package, release):
    """Inspect the actual payload before signing, without extraction or execution."""
    with gzip.GzipFile(fileobj=io.BytesIO(read(package))) as compressed:
        archive = compressed.read(2 * MAX_FILE + 1)
    require(len(archive) <= 2 * MAX_FILE, "Companion archive too large")
    expected = {"+MANIFEST", "+COMPACT_MANIFEST", *PQ_FILES}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        for item in tar:
            require(item.name in expected and item.type == tarfile.REGTYPE and not item.sparse
                    and item.size > 0, "Unexpected companion package entry")
            expected.remove(item.name)
            if item.name in PQ_FILES:
                # FreeBSD pkg normalizes numeric archive IDs to 65534 for
                # reproducibility. Installation uses the explicit owner names.
                require(item.uid == item.gid and item.uid in (0, 65534)
                        and item.uname == "root" and item.gname == "wheel"
                        and item.mode == PQ_FILES[item.name], "Unsafe companion file metadata")
                continue
            require(item.size <= 65536, "Companion manifest too large")
            manifest = json.loads(tar.extractfile(item).read())
            allowed = {"name", "origin", "version", "comment", "maintainer", "www", "abi", "arch",
                       "prefix", "flatsize", "licenselogic", "licenses", "desc", "categories", "annotations"}
            # FreeBSD pkg can list the cgo runtime's base-system libraries.
            # Do not accept external libraries, package dependencies or hooks.
            libs = manifest.pop("shlibs_required", [])
            require(isinstance(libs, list) and all(lib in ("libc.so.7", "libthr.so.3") for lib in libs),
                    "Unexpected companion library")
            if item.name == "+MANIFEST":
                files = manifest.pop("files")
                require(files.keys() == PQ_FILES.keys(), "Wrong companion file list")
                for path, mode in PQ_FILES.items():
                    attrs = files[path]
                    require(attrs["uname"] == "root" and attrs["gname"] == "wheel"
                            and attrs["perm"] == f"{mode:04o}" and not attrs.get("symlink_target"),
                            "Unsafe companion file attributes")
            require(manifest.keys() <= allowed and manifest["prefix"] == "/usr/local"
                    and manifest["name"] == PQ and manifest["origin"] == "security/" + PQ
                    and manifest["version"] == release["version"] and manifest["abi"] == ABI
                    and product(release, PQ).items() <= manifest["annotations"].items(),
                    "Unexpected companion manifest")
    require(not expected, "Incomplete companion package")


def info_line(release, name=PACKAGE):
    origin = "security/" if name == PQ else "opnsense/"
    return "|".join((name, release["version"], ABI, origin + name))


def repository(url, key):
    # pkg accepts JSON string quoting in UCL. The CE firmware hostnames.sh
    # helper also expects the bare url: key on a line of its own.
    body = json.dumps(dict(url=url, enabled=True, mirror_type="none", signature_type="pubkey",
                           pubkey=str(key), priority=0), sort_keys=True, indent=2)
    return (NAME + ": " + body.replace('\n  "url": ', '\n  url: ', 1) + "\n").encode()


def check_catalog(url, key, channel, expected=None):
    """Have the native client authenticate an isolated feed with a fresh database."""
    with tempfile.TemporaryDirectory(prefix="pkg-check-") as tmp:
        directory = Path(tmp)
        repos = directory / "repos"
        repos.mkdir()
        (repos / "only.conf").write_bytes(repository(url, key))
        cfg = directory / "empty.conf"
        cfg.write_bytes(b"\n")
        cmd = (PKG, "-C", cfg, "-R", repos, "-o", "PKG_DBDIR=" + tmp,
               "-o", "PKG_CACHEDIR=" + tmp, "-o", "INSTALL_AS_USER=yes")
        run(*cmd, "update", "-f", "-r", NAME)
        actual = run(*cmd, "rquery", "-U", "-r", NAME, "%n|%v|%q|%o").splitlines()
        require(len(actual) in (1, 2), "Unexpected package count")
        version = actual[0].split("|")[1]
        release = expected or identity(channel, version, "0" * 40, "0" * 40, companion=len(actual) == 2)
        require(sorted(actual) == sorted(info_line(release, name) for name in packages(release)),
                "Unexpected packages in native catalogue")
        if PQ in packages(release):
            annotations = {PACKAGE: {}, PQ: {}}
            rows = run(*cmd, "rquery", "-U", "-r", NAME, "%n|%At|%Av")
            for row in rows.splitlines():
                name, tag, value = row.split("|", 2)
                require(tag not in annotations[name], "Duplicate catalogue annotation")
                annotations[name][tag] = value
            if expected is None:
                release = identity(channel, version, annotations[PACKAGE]["product_hash"],
                                   annotations[PACKAGE]["product_tree"], companion=True)
            for name in packages(release):
                require(product(release, name).items() <= annotations[name].items(),
                        "Catalogue provenance mismatch")
        return version


def archive(repository_dir, ref, destination):
    data = run("git", "-C", repository_dir, "archive", "--format=tar", ref, binary=True)
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        tar.extractall(destination, filter="data")


def build(args):
    require_platform(appliance=True)
    root = Path(__file__).resolve().parents[1]
    plugins = absolute(Path(os.environ.get("PLUGINSDIR", "/usr/plugins")))
    require(run("git", "-C", plugins, "rev-parse", "HEAD") == FRAMEWORK,
            "Check out the pinned plugins framework")
    commit, tree, stamp = run("git", "-C", root, "log", "-1", "--format=%H %T %ct").split()
    require(not run("git", "-C", root, "status", "--porcelain", "--", SOURCE, "distribution"),
            "Commit or set aside local changes before building")
    with tempfile.TemporaryDirectory(prefix="plugin-build-") as tmp, output_dir(args.output) as out:
        framework = Path(tmp) / "plugins"
        work = framework / SOURCE
        archive(plugins, FRAMEWORK, framework)
        require(not work.exists(), "Plugin path already taken in framework")
        archive(root, commit + ":" + SOURCE, work)
        require(not any(f.is_symlink() for f in work.rglob("*")), "Symlink in plugin source")
        match = re.search(r"^PLUGIN_VERSION=\s*([0-9.]+)\s*$",
                          (work / "Makefile").read_text(), re.M)
        require(match, "Missing plugin version")
        version = match[1]
        if args.channel == "development":
            version += ".a" + stamp
        release = identity(args.channel, version, commit, tree, companion=True)
        run("/usr/bin/make", "-C", work, "PLUGIN_DEVEL=", "PLUGIN_VERSION=" + version,
            "PLUGIN_HASH=" + commit, "PLUGIN_TREE=" + tree, "GITVERSION=true", "package")
        file = filename(release)
        shutil.copyfile(work / "work/pkg" / file, out / file)
        run("/bin/sh", work / "pq/package.sh", out, version, commit, tree, timeout=900)
        check_package(out, release)
        raw = encode(dict(release, files=inventory(out)))
        (out / META).write_bytes(raw)
        print(f"Built {file} and {filename(release, PQ)} from {commit}, manifest SHA-256 {sha(raw)}")


def sign(args):
    require_platform()
    public = key_path("REPO_PUBLIC_KEY")
    private = key_path("REPO_SIGNING_KEY")
    require(public_bytes(public) == run("openssl", "rsa", "-in", private, "-pubout", binary=True),
            "Signing key does not match the pinned public key")
    source = absolute(args.input)
    release = validate(source, args.channel, args.commit, digest=args.digest)
    with output_dir(args.output) as stage:
        # Copy only the expected files and check the snapshot again before parsing it.
        for name in [META] + [filename(release, p) for p in packages(release)]:
            (stage / name).write_bytes(read(source / name))
        validate(stage, args.channel, args.commit, digest=args.digest)
        check_package(stage, release)
        (stage / META).unlink()
        run(PKG, "repo", stage, private)
        (stage / PUB).write_bytes(public_bytes(public))
        (stage / META).write_bytes(encode(dict(release, files=inventory(stage))))
        sign_manifest(stage, private)
        verify(stage, args.channel, args.commit, public)
        print("Signed and verified", filename(release), "key SHA-256", sha(read(public)))


def verify(directory, channel, commit, key):
    release = validate(directory, channel, commit, public=key)
    check_package(directory, release)
    check_catalog(directory.as_uri(), key, channel, release)
    return release


@contextlib.contextmanager
def locked(directory):
    absolute(directory)
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def sync(directory):
    fd = os.open(directory, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write(path, data):
    with tempfile.TemporaryDirectory(prefix=".write-", dir=path.parent) as tmp:
        pending = Path(tmp) / "pending"
        with pending.open("xb") as file:
            file.write(data)
            file.flush()
            os.fchmod(file.fileno(), 0o644)
            os.fsync(file.fileno())
        pending.replace(path)
        sync(path.parent)


def previous(link, channel, key):
    """Only trust state that was successfully signed and deployed earlier."""
    if not link.is_symlink():
        require(not link.exists(), "Foreign object at channel path")
        return None
    target = os.readlink(link)
    require(re.fullmatch(channel + "-" + HEX, target), "Unrecognised channel link")
    path = absolute(link.parent / target)
    data = read(path / META, 65536)
    require(target == channel + "-" + sha(data), "Old feed identity changed")
    if sha(read(path / PUB)) != sha(read(key)):
        key = key_path("REPO_PREVIOUS_PUBLIC_KEY")
    prior = validate(path, channel, json.loads(data)["commit"], public=key, history=True)
    require((prior["ce"], prior["abi"]) == (CE, ABI), "Unexpected previous platform")
    return prior


def promote(args):
    require_platform()
    key = key_path("REPO_PUBLIC_KEY")
    source = absolute(args.input)
    root = absolute(args.root)
    require(root.is_dir(), "Provision a trusted origin root first")
    with locked(root):
        directory = root
        for component in (CE, ARCH):
            directory = absolute(directory / component)
            if not directory.exists():
                directory.mkdir()
                directory.chmod(0o755)
            require(directory.is_dir(), "Invalid channel parent")
        live = directory / args.channel
        before = previous(live, args.channel, key)
        with tempfile.TemporaryDirectory(prefix=".promote-", dir=directory) as tmp:
            snapshot = Path(tmp) / "snapshot"
            snapshot.mkdir()
            for name in inventory(source):
                atomic_write(snapshot / name, read(source / name))
            release = verify(snapshot, args.channel, args.commit, key)
            target = args.channel + "-" + sha(read(snapshot / META))
            if before and os.readlink(live) == target:
                print("Already published", target)
                return
            if before:
                require(run(PKG, "version", "-t", before["version"], release["version"]) == "<",
                        "Only strictly newer versions can be published")
            dest = directory / target
            if dest.exists():
                # Retry after a crash between installing the snapshot and switching the pointer.
                require(inventory(dest) == inventory(snapshot), "Existing snapshot conflict")
            else:
                snapshot.chmod(0o755)
                snapshot.rename(dest)
                sync(directory)
            pending = Path(tmp) / "current"
            pending.symlink_to(target)
            pending.replace(live)
            sync(directory)
            print("Published", target)


def endpoint(base, channel):
    # No credentials, interpolation, query parameters, traversal or cleartext mirrors.
    host = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    valid = re.fullmatch(r"https://" + host + r"(?:\." + host + r")*(?::([0-9]{1,5}))?"
                         r"(?:/[A-Za-z0-9][A-Za-z0-9_.-]*)*/?", base)
    require(channel in CHANNELS and valid and 1 <= int(valid[1] or "443") <= 65535, "Invalid feed URL")
    return f"{base.rstrip('/')}/{CE}/{ARCH}/{channel}"


def owned_key():
    """Never overwrite or remove an unrelated native repository or local trust file."""
    if not CONFIG.exists() and not CONFIG.is_symlink():
        return None
    data = read(CONFIG, 4096)
    body = json.loads(data.split(b": ", 1)[1].replace(b'\n  url: ', b'\n  "url": ', 1))
    key = Path(body["pubkey"])
    require(key.parent == KEYS and data == repository(body["url"], key)
            and key.name == NAME + "-" + sha(read(key, 16384)) + ".pem",
            "Local repository or trust pin was modified")
    return key


def client(args):
    # Keep a way to remove this feed after an ABI upgrade.
    require_platform(appliance=True, removing=args.command == "disable")
    absolute(CONFIG.parent)
    absolute(KEYS)
    with locked(CONFIG.parent):
        old = owned_key()
        if args.command == "disable":
            if old:
                CONFIG.unlink()
                sync(CONFIG.parent)
                old.unlink()
            print("Feed disabled. Installed plugins remain installed.")
            return
        data = public_bytes(absolute(args.public_key))
        require(sha(data) == args.fingerprint, "Pinned public key fingerprint mismatch")
        url = endpoint(args.url, args.channel)
        KEYS.mkdir(mode=0o755, exist_ok=True)
        key = KEYS / (NAME + "-" + args.fingerprint + ".pem")
        new = key != old
        # The previous configuration stays in place during the authenticated dry run.
        if new:
            require(not key.exists() and not key.is_symlink(), "Foreign key at destination")
            atomic_write(key, data)
        try:
            version = check_catalog(url, key, args.channel)
        except Exception:
            if new:
                key.unlink()
            raise
        atomic_write(CONFIG, repository(url, key))
        if new and old:
            old.unlink()
        print(f"Verified {PACKAGE} {version} from {url}. Run pkg update -f -r {NAME}.")


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="command", required=True)
    for name in ("build", "sign", "verify", "promote", "enable", "disable"):
        command = commands.add_parser(name)
        if name != "disable":
            command.add_argument("--channel", choices=CHANNELS, required=True)
        if name in ("sign", "verify", "promote"):
            command.add_argument("--input", type=Path, required=True)
            command.add_argument("--commit", required=True)
        if name in ("build", "sign"):
            command.add_argument("--output", type=Path, required=True)
        if name == "sign":
            command.add_argument("--digest", required=True, help="Approved unsigned release.json SHA-256")
        if name == "promote":
            command.add_argument("--root", type=Path, required=True)
        if name == "enable":
            command.add_argument("--url", required=True)
            command.add_argument("--public-key", type=Path, required=True)
            command.add_argument("--fingerprint", required=True)
    args = cli.parse_args(argv)
    if args.command == "verify":
        require_platform()
        verify(absolute(args.input), args.channel, args.commit, key_path("REPO_PUBLIC_KEY"))
        print("Verified", args.commit)
    else:
        dict(build=build, sign=sign, promote=promote, enable=client, disable=client)[args.command](args)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, IndexError, OSError, EOFError, subprocess.SubprocessError,
            tarfile.TarError) as err:
        msg = type(err).__name__
        if type(err) is ValueError and re.fullmatch(r"[a-zA-Z0-9._ ()/-]{1,120}", str(err)):
            msg = str(err)
        sys.exit("Release stopped: " + msg)
