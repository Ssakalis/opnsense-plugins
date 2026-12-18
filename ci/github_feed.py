"""Publish a signed native feed as Release assets, or verify selected Releases for Pages."""
# SPDX-License-Identifier: BSD-2-Clause
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "distribution"))
import release
from release import require

sys.path.insert(0, str(Path(__file__).resolve().parent))
import unsigned


def gh(*args):
    result = subprocess.run(["gh", *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=180)
    require(result.returncode == 0, "GitHub command failed. Check permissions, tag and release state.")
    return result.stdout


def endpoint(path):
    return f"repos/{os.environ['GITHUB_REPOSITORY']}/{path}"


def api(path):
    return json.loads(gh("api", endpoint(path)))


def tag_name(channel, commit):
    require(channel in release.CHANNELS and re.fullmatch(release.REV, commit),
            "Expected a package channel and a full lowercase commit SHA")
    return f"opnsense-{channel}-{commit}"


def verify(directory, channel, commit, *, history=False):
    public = directory / release.PUB
    pin = os.environ.get(f"OPNSENSE_{channel.upper()}_SHA256", "")
    require(re.fullmatch(release.HEX, pin) and release.sha(release.read(public, 16384)) == pin,
            f"Missing or mismatched {channel} signing key fingerprint")
    meta = release.validate(directory, channel, commit, public=public, history=history)
    require(history or meta["schema"] == 2, "Expected both the plugin and the companion package")
    return meta


def admin():
    for actor in {os.environ["GITHUB_ACTOR"], os.environ["GITHUB_TRIGGERING_ACTOR"]}:
        require(re.fullmatch(r"[a-zA-Z0-9_-]+", actor) and
                api(f"collaborators/{actor}/permission")["permission"] == "admin",
                "Only repository administrators may publish or retry a release")
    require(api("git/ref/heads/main")["object"]["sha"] == os.environ["GITHUB_SHA"],
            "The main branch changed, test and approve a new run")


def authorize(channel):
    admin()
    stage = os.environ["STAGE"]
    require(channel in release.CHANNELS and stage in ("build", "sign", "github-release"),
            "Unsupported request")
    if stage != "build":
        pin = os.environ.get(f"OPNSENSE_{channel.upper()}_SHA256", "")
        require(os.environ.get("SIGN") == "true" and re.fullmatch(release.HEX, pin),
                "Enable signing and configure the channel fingerprint")
    if stage == "github-release":
        require(os.environ.get("PUBLISH") == "true" and os.environ.get("CONFIRM") == "true",
                "Release not confirmed")


def preflight(channel, directory):
    admin()
    commit = os.environ["GITHUB_SHA"]
    unsigned.verify(directory, unsigned.source(channel, commit), os.environ["DIGEST"])


def approved_pair(channel, directory):
    commit = os.environ["GITHUB_SHA"]
    meta = verify(directory, channel, commit)
    require(meta == unsigned.source(channel, commit), "Unexpected signed source")
    names = [release.filename(meta, name) for name in release.packages(meta)]
    files = {f: release.sha(release.read(directory / f)) for f in names}
    require(release.sha(release.encode(dict(meta, files=files))) == os.environ["DIGEST"],
            "Package bytes differ from the approved build")
    return meta


def release_index(channel):
    """List the channel including prereleases. GitHub's 'latest' excludes them."""
    prefix = f"opnsense-{channel}-"
    records = {}
    page = 1
    while True:
        rows = api(f"releases?per_page=100&page={page}")
        require(isinstance(rows, list) and len(rows) <= 100, "Invalid release listing")
        for row in rows:
            tag = row["tag_name"]
            if tag.startswith(prefix):
                commit = tag.removeprefix(prefix)
                require(tag == tag_name(channel, commit) and row["draft"] is False
                        and row["published_at"] and type(row["id"]) is int and row["id"] > 0
                        and commit not in records, "Ambiguous or incomplete release history")
                # Our own verification downloads may increment download_count.
                fields = ("name", "state", "size", "digest", "updated_at")
                assets = {asset["id"]: tuple(asset.get(field) for field in fields)
                          for asset in row.get("assets", [])}
                records[commit] = (row["id"], row.get("updated_at"), assets)
        if len(rows) < 100:
            return records
        page += 1


def manifest(directory):
    return json.loads(release.read(directory / release.META, 65536))


def publish(channel, directory):
    commit = os.environ["GITHUB_SHA"]
    tag = tag_name(channel, commit)
    admin()
    meta = approved_pair(channel, directory)
    candidate = manifest(directory)
    records = release_index(channel)
    # Check every signed predecessor, independent of list order and the latest flag.
    for prior in records:
        with tempfile.TemporaryDirectory() as tmp:
            previous = download(channel, prior, Path(tmp), history=True)
            platform = previous["ce"], previous["abi"].rsplit(":", 1)[-1]
            if platform == (release.CE, release.ARCH):
                changed = release.advances(manifest(Path(tmp)), candidate)
                require(not changed or prior != commit, "Release tag already in use")
            else:
                require(prior != commit, "Platform already uses this tag")
    # The channel workflow holds its concurrency slot across the approval gates.
    admin()
    require(records == release_index(channel), "Release history changed during validation")
    if commit in records:
        print("Already published", tag)
        return
    title = f"{release.PACKAGE} {meta['version']} ({channel})"
    # Reserve the exact tag with a create-only request. Never edit a tag or retry an upload in place.
    gh("api", endpoint("git/refs"), "-f", "ref=refs/tags/" + tag, "-f", "sha=" + commit)
    gh("release", "create", tag, "--repo", os.environ["GITHUB_REPOSITORY"], "--verify-tag",
       "--latest=true" if channel == "stable" else "--latest=false", "--title", title, "--notes",
       f"OPNsense CE {release.CE} · FreeBSD 15 {release.ARCH} · {commit}\n\n"
       "Install **os-mullvad-rotator** from the signed repository. "
       "**mullvad-rotator-pq** is optional. Quantum resistance is experimental and off by default. "
       "[Live test results and limitations](https://ssakalis.github.io/opnsense-plugins/tests.html).\n\n"
       "[Repository setup](https://ssakalis.github.io/opnsense-plugins/distribution.html) · "
       "[Profile setup](https://ssakalis.github.io/opnsense-plugins/setup.html)\n\n"
       f"Confirm the public key SHA-256 independently before installation: `{release.sha(release.read(directory / release.PUB))}`",
       *(["--prerelease"] if channel == "development" else []),
       *[str(p) for p in sorted(directory.iterdir())])
    print("Published", tag)


def download(channel, commit, directory, *, history=False):
    tag = tag_name(channel, commit)
    ref = api("git/ref/tags/" + tag)["object"]
    require(ref["type"] == "commit" and ref["sha"] == commit, "Release tag no longer matches the pin")
    info = api("releases/tags/" + tag)
    require(info["tag_name"] == tag and info["draft"] is False and 1 <= len(info["assets"]) <= 20,
            "Expected a published package release")
    for asset in info["assets"]:
        name, size, number = asset["name"], asset["size"], asset["id"]
        require(release.FILENAME.fullmatch(name) and asset["state"] == "uploaded"
                and 0 < size <= release.MAX_FILE and type(number) is int and number > 0,
                "Invalid release asset")
        data = gh("api", endpoint(f"releases/assets/{number}"), "-H", "Accept: application/octet-stream")
        require(len(data) == size, "Incomplete release asset")
        with (directory / name).open("xb") as file:
            file.write(data)
    return verify(directory, channel, commit, history=history)


def authenticated_release(channel, commit, *, platform=None):
    """Revalidate all signed files at the exact GitHub tag, including the package inventory."""
    with tempfile.TemporaryDirectory() as tmp:
        prior = download(channel, commit, Path(tmp), history=True)
        require((prior["ce"], prior["abi"]) == (platform or (release.CE, release.ABI)),
                "Unexpected release platform")
        return manifest(Path(tmp))


def compare_pages(channel, previous, candidate):
    import verify_feed
    live, record = previous
    reference = os.environ.get(f"PRIOR_{channel.upper()}", "")
    target = release.sha(release.encode(candidate))
    floor = live or record
    if floor is None:
        # workflow_dispatch input scoped to a single channel, canonical signed
        # target, and fresh administrator review. Never persist it in variables.
        require(reference == "init:" + target and os.environ.get("GITHUB_RUN_ATTEMPT") == "1",
                "Fresh administrator initialization of this exact signed channel required")
    elif floor == verify_feed.UNCONFIRMED:
        # Emergency removal with no usable history. The reviewer must supply
        # independent proof of the last successful deployment *and* the target.
        match = re.fullmatch(f"restore:({release.REV}):({release.HEX}):{target}", reference)
        require(match and os.environ.get("GITHUB_RUN_ATTEMPT") == "1", "Unconfirmed previous deployment")
        floor = authenticated_release(channel, match[1])
        require(release.sha(release.encode(floor)) == match[2], "Incorrect restored reference")
    else:
        require(release.sha(release.encode(floor)) == reference, "Review the last deployed manifest SHA-256")
        if live is None:
            require(authenticated_release(channel, floor["commit"]) == floor, "Archived Release mismatch")
    advanced = release.advances(floor, candidate)
    require(not advanced or candidate["framework"] == release.FRAMEWORK, "Retired candidate framework")


def verified_history(location, expected):
    """Revalidate a retired platform against its pinned, fully signed Release."""
    import verify_feed
    ce, abi, channel = verify_feed.history_paths()[location]
    with tempfile.TemporaryDirectory() as tmp:
        record = verify_feed.archived(Path(tmp), channel, location=location)
        if not expected:
            require(record is None, "Unlisted historical record")
            return None
        require(record and record != verify_feed.UNCONFIRMED, "Missing or unconfirmed historical record")
        raw = release.read(Path(tmp) / release.META)
        require(release.sha(raw) == expected and
                authenticated_release(channel, record["commit"], platform=(ce, abi)) == record,
                "Invalid historical release reference")
        return raw


def pages(site):
    import verify_feed
    require(release.absolute(site).is_dir(), "Use a fresh Pages output directory")
    # A Pages deployment replaces the entire site. A missing variable must never remove a feed.
    pins = {channel: os.environ.get(f"OPNSENSE_PAGES_{channel.upper()}", "") for channel in release.CHANNELS}
    require(all(pin == "off" or re.fullmatch(release.REV, pin) for pin in pins.values()),
            "Set both OPNSENSE_PAGES_STABLE and OPNSENSE_PAGES_DEVELOPMENT to a commit or 'off'")
    selected = {}
    if any(commit != "off" for commit in pins.values()):
        admin()
    with tempfile.TemporaryDirectory(dir=site.parent) as tmp:
        stage = Path(tmp)
        deployed = {}
        index = verify_feed.history_index()
        inventory, retired = {}, {}
        for location, (ce, abi, channel) in verify_feed.history_paths().items():
            if (ce, abi) == (release.CE, release.ABI):
                continue
            retired[location] = inventory[location] = index[location]
            raw = verified_history(location, index[location])
            if raw:
                destination = stage / verify_feed.HISTORY / location
                destination.mkdir(parents=True)
                (destination / release.META).write_bytes(raw)
        for channel, commit in pins.items():
            location = f"{release.CE}/{release.ARCH}/{channel}"
            disabled = commit == "off"
            fingerprint = os.environ.get(f"OPNSENSE_{channel.upper()}_SHA256", "")
            if not disabled:
                directory = stage / release.CE / release.ARCH / channel
                directory.mkdir(parents=True)
                candidate = download(channel, commit, directory, history=True)
                require(candidate["schema"] == 2 and (candidate["ce"], candidate["abi"]) ==
                        (release.CE, release.ABI), "Expected a package pair for this platform")
            elif not fingerprint:
                # A never-enabled channel may have no key yet. No real feed
                # can authenticate under this sentinel.
                fingerprint = "0" * 64
            try:
                previous = verify_feed.observed(channel, fingerprint)
                if index is not None and location in index:
                    prior = release.sha(release.encode(previous[1])) if previous[1] else ""
                    require(prior == index[location], "Changed or missing indexed history")
                deployed[channel] = fingerprint, previous
            except (ValueError, TypeError, KeyError):
                # Transport outages are inconclusive. Abort the whole build
                # instead of manufacturing history for a never-used channel.
                if not disabled:
                    raise
                # Allow emergency shutdown even if authentication failed, but
                # leave a blocking record instead of granting a fresh start.
                previous = None, verify_feed.UNCONFIRMED
            if disabled:
                record = previous[0] or previous[1]
                reference = os.environ.get(f"PRIOR_{channel.upper()}", "")
                if reference and (not record or release.sha(release.encode(record)) != reference):
                    record = verify_feed.UNCONFIRMED
                if record == verify_feed.UNCONFIRMED:
                    print("Unconfirmed previous deployment", channel)
            else:
                record = manifest(directory)
                compare_pages(channel, previous, record)
                selected[channel] = candidate
                print("Verified", channel, commit, "release.json SHA-256", release.sha(release.encode(record)))
            inventory[location] = release.sha(release.encode(record)) if record else ""
            if record:
                history = stage / verify_feed.HISTORY / release.CE / release.ARCH / channel
                history.mkdir(parents=True)
                (history / release.META).write_bytes(release.encode(record))
        # A concurrent change to either Release, feed or record invalidates the entire site.
        for channel in selected:
            record = manifest(stage / release.CE / release.ARCH / channel)
            require(authenticated_release(channel, pins[channel]) == record,
                    "Selected GitHub Release changed during validation")
            _, previous = deployed[channel]
            if previous[0] is None:
                compare_pages(channel, previous, record)
        for channel, (fingerprint, previous) in deployed.items():
            verify_feed.recheck(channel, fingerprint, previous)
        for location, expected in retired.items():
            verified_history(location, expected)
        require(verify_feed.history_index() == index, "History inventory changed during validation")
        (stage / verify_feed.HISTORY).mkdir(exist_ok=True)
        (stage / verify_feed.HISTORY / verify_feed.INDEX).write_bytes(release.encode(inventory))
        require(not any((site / name).exists() or (site / name).is_symlink()
                        for name in (release.CE, verify_feed.HISTORY)), "Use a fresh Pages output")
        for child in stage.iterdir():
            child.rename(site / child.name)
    return selected


def build_pages(site):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "site"))
    from build import build
    with tempfile.TemporaryDirectory(dir=site.parent) as tmp:
        output = Path(tmp) / "complete"
        output.mkdir()
        selected = pages(output)
        docs = Path(tmp) / "docs"
        build(docs, stable_version=selected.get("stable", {}).get("version", ""),
              development_version=selected.get("development", {}).get("version", ""))
        for child in docs.iterdir():
            child.rename(output / child.name)
        release.absolute(site)
        require(not site.exists() or (site.is_dir() and not any(site.iterdir())), "Use a fresh Pages output")
        output.replace(site)


if __name__ == "__main__":
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("GITHUB_REF") == "refs/heads/main"
            and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch", "Manual main workflow required")
    if sys.argv[1:] == ["authorize"]:
        authorize(os.environ["CHANNEL"])
    elif sys.argv[1:] == ["preflight"]:
        preflight(os.environ["CHANNEL"], Path("unsigned"))
    elif sys.argv[1:] == ["verify"]:
        approved_pair(os.environ["CHANNEL"], Path("signed"))
    elif sys.argv[1:] == ["release"]:
        publish(os.environ["CHANNEL"], Path("signed"))
    elif sys.argv[1:] == ["pages"]:
        build_pages(Path(os.environ["RUNNER_TEMP"]) / "pages")
        admin()
    else:
        raise SystemExit("Expected authorize, preflight, verify, release or pages")
