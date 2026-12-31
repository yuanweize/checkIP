"""Generate offline reports from local access logs you are authorized to inspect."""

import argparse
import ipaddress
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path


_SAFE_UID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def safe_uid(uid):
    return _SAFE_UID.fullmatch(uid) is not None


def _validate_port(port):
    # Avoid accepting non-ASCII digits or attempting a huge integer conversion.
    digits = port.lstrip("0") or "0"
    if not re.fullmatch(r"[0-9]+", port) or len(digits) > 5 or int(digits) > 65535:
        raise ValueError("invalid port")


def source_ip(value):
    """Accept IPv4, IPv4:port, and bracketed IPv6, with optional transport."""
    if value.startswith(("tcp:", "udp:")):
        value = value[4:]
    if value.startswith("["):
        host, close, rest = value[1:].partition("]")
        if not close or (rest and not rest.startswith(":")):
            raise ValueError("invalid bracketed address")
        if rest:
            _validate_port(rest[1:])
        value = host
    elif value.count(":") == 1:
        host, _, port = value.partition(":")
        _validate_port(port)
        value = host
    return str(ipaddress.ip_address(value))


def parse_line(line):
    fields = line.split()
    if len(fields) < 6 or not fields[-1].startswith("email:"):
        return None
    uid = fields[-1][6:].split("@", 1)[0]
    if not safe_uid(uid):
        return None
    try:
        address = source_ip(fields[2])
    except ValueError:
        return None
    _, separator, destination = fields[4].partition(":")
    if not separator or not destination:
        return None
    return uid, fields[0], fields[1], address, destination


def load_cities(path):
    if path is None:
        return {}
    with Path(path).open(encoding="utf-8") as file:
        data = json.load(file)
    if not isinstance(data, dict):
        raise ValueError("city map must be a JSON object")
    result = {}
    for address, city in data.items():
        address = str(ipaddress.ip_address(address))
        if city is not None and not isinstance(city, str):
            raise ValueError("city values must be strings or null")
        if city:
            result[address] = " ".join(city.split())
    return result


def checkip(uid="", log_path="access.log", output_dir=".", cities=None, *, report_skipped=False):
    """Return written report paths; never contact any external service."""
    if uid and not safe_uid(uid):
        raise ValueError("UID must contain only letters, digits, dot, underscore or hyphen")
    cities = cities or {}
    groups = defaultdict(list)
    if uid:
        groups[uid]  # Preserve an explicitly selected empty report.
    total = skipped = 0
    with Path(log_path).open(encoding="utf-8", errors="replace") as log:
        for line in log:
            if not line.strip():
                continue
            total += 1
            record = parse_line(line)
            if record is None:
                skipped += 1
                continue
            record_uid, date, time, address, destination = record
            if uid and record_uid != uid:
                continue
            city = cities.get(address) or "unknown"
            groups[record_uid].append(f"{date} {time} IP: {address} City:{city}        {destination}\n")

    if report_skipped and skipped:
        print(f"checkIP: skipped {skipped} of {total} records (unsupported or malformed)",
              file=sys.stderr)

    # Reject UID names that collide on case-insensitive filesystems before
    # creating output, consistently on all platforms.
    names = set()
    for record_uid in groups:
        name = (record_uid + ".txt").casefold()
        if name in names:
            raise ValueError("UIDs have conflicting report filenames")
        names.add(name)

    root = Path(output_dir)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    written = []
    # Exclusive creation also rejects existing symlinks and preserves earlier reports.
    for record_uid, lines in sorted(groups.items()):
        path = root / (record_uid + ".txt")
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        created = os.fstat(fd)
        try:
            try:
                output = os.fdopen(fd, "w", encoding="utf-8")
            except BaseException:
                os.close(fd)
                raise
            with output:
                output.writelines(lines)
        except BaseException:
            # Remove only this attempt's incomplete file, never a preexisting
            # report or a replacement we can detect.
            try:
                current = path.lstat()
                if (current.st_dev, current.st_ino) == (created.st_dev, created.st_ino):
                    path.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                if report_skipped:
                    print("checkIP: incomplete report cleanup failed; inspect the output directory",
                          file=sys.stderr)
            raise
        written.append(path)
    return written


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", default="access.log", help="local access log")
    parser.add_argument("--uid", default="", help="exact UID before @ (default: all)")
    parser.add_argument("--output-dir", default=".", help="new report directory")
    parser.add_argument("--city-map", help="optional local JSON mapping IP addresses to cities")
    args = parser.parse_args()
    try:
        checkip(args.uid, args.log, args.output_dir, load_cities(args.city_map), report_skipped=True)
    except (OSError, ValueError) as error:
        parser.exit(1, f"checkIP: {error}\n")


if __name__ == "__main__":
    main()
