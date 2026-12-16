"""Sign only the approved pair inside the separate GitHub-hosted FreeBSD guest."""
import base64
import os
from pathlib import Path
import re
import sys
import tempfile
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "distribution"))
import release
from release import require


def sign(directory, channel, commit, digest, pin, secret):
    require(channel in release.CHANNELS and re.fullmatch(release.REV, commit)
            and re.fullmatch(release.HEX, digest) and re.fullmatch(release.HEX, pin)
            and secret, "Missing signing inputs")
    source = directory / "unsigned"
    meta = release.validate(source, channel, commit, digest=digest)
    require(meta["schema"] == 2, "Expected both packages")
    # Keys must be outside the runner's synchronized worktree. No credentials
    # are inherited by openssl/pkg subprocesses (see release.run).
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        scratch = Path(tmp).resolve(strict=True)
        key, public = scratch / "key.pem", scratch / "public.pem"
        with key.open("xb") as private:
            os.fchmod(private.fileno(), 0o400)
            private.write(base64.b64decode(secret, validate=True))
        release.run("openssl", "rsa", "-in", key, "-pubout", "-out", public, "-passin", "pass:")
        require(release.sha(release.public_bytes(public)) == pin, "Incorrect signing key")
        os.environ.update(REPO_SIGNING_KEY=str(key), REPO_PUBLIC_KEY=str(public))
        try:
            release.sign(SimpleNamespace(channel=channel, commit=commit, digest=digest, input=source,
                                         output=directory / "signed"))
        finally:
            os.environ.pop("REPO_SIGNING_KEY", None)
            os.environ.pop("REPO_PUBLIC_KEY", None)


if __name__ == "__main__":
    os.umask(0o077)
    secret = os.environ.pop("PKG_SIGNING_KEY_B64", "")
    release.require_platform()
    require(os.geteuid() != 0 and os.environ.get("GITHUB_REF") == "refs/heads/main"
            and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch", "Manual main workflow required")
    channel = os.environ["CHANNEL"]
    sign(Path.cwd(), channel, os.environ["GITHUB_SHA"], os.environ["DIGEST"],
         os.environ.get(f"OPNSENSE_{channel.upper()}_SHA256", ""), secret)
