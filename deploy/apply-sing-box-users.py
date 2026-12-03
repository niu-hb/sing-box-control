#!/usr/bin/env python3
"""Validate and apply a staged change to specific sing-box user lists."""
import copy
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

MAX_PROFILE = 8 << 20


def read_candidate(path):
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("invalid candidate file")
            payload = stream.read(MAX_PROFILE + 1)
    finally:
        os.close(directory)
    if len(payload) > MAX_PROFILE:
        raise ValueError("candidate exceeds size limit")
    return json.loads(payload)


def editable_inbounds(profile, tags):
    result = {}
    for inbound in profile["inbounds"]:
        tag = inbound.get("tag")
        if tag not in tags:
            continue
        if tag in result or inbound["type"] not in ("vless", "hysteria2", "anytls"):
            raise ValueError("invalid managed inbound")
        result[tag] = inbound
    if set(result) != tags:
        raise ValueError("managed inbound is absent")
    return result


def merge_users(original, candidate, tags):
    result = copy.deepcopy(original)
    current = editable_inbounds(result, tags)
    staged = editable_inbounds(candidate, tags)
    for tag, inbound in current.items():
        if inbound["type"] != staged[tag]["type"]:
            raise ValueError("managed protocol changed")
        users = staged[tag]["users"]
        if not isinstance(users, list) or len(users) > 3000:
            raise ValueError("invalid user list")
        inbound["users"] = users
    active = result.get("experimental", {}).get("v2ray_api", {}).get("stats")
    if active is not None:
        users = candidate["experimental"]["v2ray_api"]["stats"]["users"]
        if not isinstance(users, list) or len(users) > 3000 or any(
            not isinstance(user, str) or len(user) > 120 for user in users
        ):
            raise ValueError("invalid Stats user list")
        active["users"] = users
    return result


def command(*args):
    subprocess.run(args, check=True, timeout=10, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def atomic_profile(path, data, file_stat):
    fd, name = tempfile.mkstemp(prefix=".sbc-users-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchown(stream.fileno(), file_stat.st_uid, file_stat.st_gid)
            os.fchmod(stream.fileno(), stat.S_IMODE(file_stat.st_mode))
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        return Path(name)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


def apply(staged, live, binary, unit, tags):
    info = live.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0:
        raise ValueError("live profile must be a root-owned regular file")
    before = live.read_bytes()
    updated = merge_users(json.loads(before), read_candidate(staged), tags)
    if updated == json.loads(before):
        return
    next_file = atomic_profile(live, (json.dumps(updated, ensure_ascii=False, indent=2) + "\n").encode(), info)
    restore_file = None
    try:
        command(binary, "check", "-c", str(next_file))
        if live.read_bytes() != before:
            raise ValueError("live profile changed concurrently")
        restore_file = atomic_profile(live, before, info)
        os.replace(next_file, live)
        try:
            command("/usr/bin/systemctl", "reload", unit)
            command("/usr/bin/systemctl", "is-active", "--quiet", unit)
        except (OSError, subprocess.SubprocessError):
            os.replace(restore_file, live)
            command("/usr/bin/systemctl", "restart", unit)
            raise
    finally:
        next_file.unlink(missing_ok=True)
        if restore_file is not None:
            restore_file.unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        _, staged, live, binary, unit, *tags = sys.argv
        if not tags:
            raise ValueError("managed inbound tags are required")
        apply(Path(staged), Path(live), binary, unit, set(tags))
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        sys.exit("sing-box user update failed validation or reload")
