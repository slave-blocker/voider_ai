#!/usr/bin/env python3
"""Refresh package pins on the freshly installed Alpine Raspberry Pi harness."""
import datetime
import hashlib
import tarfile
import json
from pathlib import Path
import subprocess
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
PACKAGES = {
    "build": """build-base busybox-suid linux-headers openssl openssl-dev
                git openssh-client-default python3 util-linux parted coreutils dosfstools e2fsprogs tar gzip""",
    "image": """alpine-base linux-rpi raspberrypi-bootloader linux-firmware-brcm
                linux-firmware-cypress ifupdown-ng iproute2 iptables ip6tables nftables wireguard-tools
                tor tor-openrc openssh openssh-server-pam openssh-sftp-server libnetfilter_conntrack
                bridge-utils busybox busybox-extras netcat-openbsd wget curl openssl libstdc++
                libgpiod util-linux e2fsprogs dosfstools tar chrony""",
    "conntrack": "conntrack-tools",
}


def refresh(branch):
    lockfile = ROOT / "config/build-dependencies.json"
    cache = ROOT / "image-work/packages"
    cache.mkdir(parents=True, exist_ok=True)
    lock = {"format": 1, "arch": "aarch64", "alpine": branch}
    old = json.loads(lockfile.read_text())
    for group, roots in PACKAGES.items():
        recurse = [] if group == "conntrack" else ["--recursive"]
        query = ["apk", "query", "--from", "repositories", *recurse, "--format", "json",
                 "--fields", "name,version,origin,download-url", *roots.split()]
        selected = json.loads(subprocess.check_output(query))
        if not selected:
            raise ValueError(f"no packages resolved for {group}")
        subprocess.run(["apk", "fetch", "--from", "repositories", *recurse,
                        "--output", str(cache), *roots.split()], check=True)
        records = []
        for item in sorted(selected, key=lambda p: p["name"]):
            name, version, url = item["name"], item["version"], item["download-url"]
            filename = f"{name}-{version}.apk"
            source = urlsplit(url)
            suffix = "/".join(source.path.split("/")[-4:])
            if source.scheme not in ("http", "https") or suffix not in {
                    f"v{branch}/{repo}/aarch64/{filename}" for repo in ("main", "community")}:
                raise ValueError(f"unexpected package URL {url}")
            url = f"https://dl-cdn.alpinelinux.org/alpine/{suffix}"
            with (cache / filename).open("rb") as archive:
                sha = hashlib.file_digest(archive, "sha256").hexdigest()
            records.append(dict(name=name, version=version, origin=item["origin"], file=filename,
                                url=url, sha256=sha))
        subprocess.run(["apk", "verify", *(str(cache / p["file"]) for p in records)], check=True)
        if group == "conntrack":
            tool, = records
            with tarfile.open(cache / tool["file"], "r:gz") as apk:
                binary = apk.extractfile("usr/sbin/conntrack").read()
            lock[group] = dict(tool, binary_sha256=hashlib.sha256(binary).hexdigest())
        else:
            lock[group] = records
    previous = {k: v for k, v in old.items() if k != "source_date_epoch"}
    today = datetime.datetime.now(datetime.timezone.utc).date()
    midnight = datetime.datetime.combine(today, datetime.time(), datetime.timezone.utc)
    lock["source_date_epoch"] = old["source_date_epoch"] if lock == previous else int(midnight.timestamp())
    tmp = lockfile.with_suffix(".json.new")
    tmp.write_text(json.dumps(lock, indent=2) + "\n")
    tmp.replace(lockfile)


if __name__ == "__main__":
    if subprocess.check_output(["apk", "--print-arch"], text=True).strip() != "aarch64":
        raise SystemExit("Run on the aarch64 Alpine harness")
    refresh(".".join(Path("/etc/alpine-release").read_text().strip().split(".")[:2]))
