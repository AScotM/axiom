# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only Linux consistency checks and informational inventories."""

from __future__ import annotations

import hashlib
import pathlib
import re
import shlex
import shutil
import time

from core import (build_report, command, command_status, finding, read, read_file)

CONFIG_PATHS = ("/etc/fstab", "/etc/selinux/config", "/etc/ssh/sshd_config", "/etc/sysctl.conf")
PROC_LIMIT = 4096
PROC_TIME_LIMIT = 5.0
MAP_LIMIT = 2 * 1024 * 1024
MAP_TOTAL_LIMIT = 64 * 1024 * 1024
AFFECTED_LIMIT = 100
PATHS_LIMIT = 20
MEMORY_WARNING_PERCENT = 90.0

KERNEL_PACKAGES = {
    "kernel", "kernel-core", "kernel-uek", "kernel-uek-core", "kernel-rt", "kernel-rt-core",
    "kernel-debug", "kernel-debug-core", "kernel-lt", "kernel-lt-core", "kernel-ml",
    "kernel-ml-core", "kernel-default", "kernel-default-base", "kernel-longterm",
    "kernel-vanilla", "kernel-xen", "kernel-pae", "kernel-hardened",
}


def os_release():
    raw = read("/etc/os-release") or read("/usr/lib/os-release") or ""
    result = {}
    for line in raw.splitlines():
        if line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        try:
            result[key.strip()] = " ".join(shlex.split(value, comments=False))
        except ValueError:
            continue
    return result


def package_manager():
    release = os_release()
    ids = set((release.get("ID", "") + " " + release.get("ID_LIKE", "")).casefold().split())
    if ids & {"fedora", "rhel", "centos", "rocky", "almalinux", "ol", "suse", "opensuse", "sles"}:
        return "rpm"
    if ids & {"debian", "ubuntu", "linuxmint"}:
        return "deb"
    rpm, deb = shutil.which("rpm"), shutil.which("dpkg-query")
    if rpm and not deb:
        return "rpm"
    if deb and not rpm:
        return "deb"
    return None


def rpm_kernel_versions(output):
    versions = set()
    for line in output.splitlines():
        fields = line.split("\t")
        if len(fields) != 2:
            continue
        name, release = fields
        if name in KERNEL_PACKAGES or re.fullmatch(r"kernel-[a-zA-Z0-9_-]+-core", name):
            if release:
                versions.add(release)
    return sorted(versions)


def deb_kernel_versions(output):
    versions = set()
    for line in output.splitlines():
        fields = line.split("\t", 1)
        if len(fields) != 2 or not fields[0].strip().startswith("ii"):
            continue
        package = fields[1].split(":", 1)[0].strip()
        match = re.fullmatch(r"linux-image-(?:unsigned-)?([0-9].*)", package)
        if match:
            versions.add(match.group(1))
    return sorted(versions)


def kernel():
    import os
    running = os.uname().release
    manager = package_manager()
    evidence = {"running": running, "manager": manager, "installed": None, "providers": None}
    advice = ("Check boot selection, package manager, container/VM boundaries and alternative kernel packages. "
              "This is not a newest-kernel test.")
    if manager == "rpm":
        # Exact kernel-uname-r capability supports Fedora and alternative
        # kernel providers such as UEK where the package names differ.
        provider = command("rpm", "-q", "--whatprovides", f"kernel-uname-r = {running}")
        if provider.ok and provider.stdout:
            evidence["providers"] = sorted(set(provider.stdout.splitlines()))
            return [finding("kernel.inventory", "pass",
                            "Running release has an installed RPM capability provider", evidence, advice)]
        result = command("rpm", "-qa", "--qf", r"%{NAME}\t%{VERSION}-%{RELEASE}.%{ARCH}\n", "kernel*")
        if result.ok:
            evidence["installed"] = rpm_kernel_versions(result.stdout)
        else:
            evidence["query_status"] = command_status(result)
    elif manager == "deb":
        result = command("dpkg-query", "-W", "-f=" + r"${db:Status-Abbrev}\t${Package}\n", "linux-image-*")
        if result.ok:
            evidence["installed"] = deb_kernel_versions(result.stdout)
        else:
            evidence["query_status"] = command_status(result)
    if evidence["installed"] is None or not evidence["installed"]:
        return [finding("kernel.inventory", "unknown", "Supported kernel package inventory unavailable", evidence, advice)]
    installed = running in evidence["installed"]
    return [finding("kernel.inventory", "pass" if installed else "warn",
                    "Running kernel found in package inventory" if installed else
                    "Running kernel not found in supported package inventory", evidence, advice)]


def parse_units(output, services_only=False):
    units, invalid = set(), 0
    for line in output.splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "●":
            parts = parts[1:]
        if not parts or "." not in parts[0] or (services_only and not parts[0].endswith(".service")):
            invalid += 1
            continue
        units.add(parts[0])
    return sorted(units), invalid


def systemd():
    result = command("systemctl", "--failed", "--no-legend", "--plain", "--no-pager")
    if not result.ok:
        return [finding("systemd.failed", "unknown", "Systemd manager unavailable",
                        {"query_status": command_status(result)})]
    units, invalid = parse_units(result.stdout)
    state = "warn" if units else "unknown" if invalid else "pass"
    return [finding("systemd.failed", state,
                    "Failed units present" if units else "Failed-unit output incomplete" if invalid else
                    "No failed units reported by the visible systemd manager",
                    {"units": units, "invalid_rows": invalid},
                    "Inspect systemctl status and journalctl -u for affected units.")]


def deleted_paths(text):
    paths = set()
    for line in text.splitlines():
        fields = line.split(None, 5)
        if len(fields) != 6:
            continue
        path = fields[5].strip()
        if path.startswith("/") and path.endswith(" (deleted)") and not path.startswith(("/memfd:", "/SYSV")):
            paths.add(path[:-len(" (deleted)")])
    return sorted(paths)


def processes(proc_root=pathlib.Path("/proc")):
    scanned, denied, unavailable, disappeared, capped = 0, 0, 0, 0, False
    affected, affected_total, bytes_read = [], 0, 0
    started = time.monotonic()
    try:
        # Keep iteration lazy: do not enumerate all PIDs into an unbounded list.
        for proc in proc_root.iterdir():
            if not proc.name.isdigit():
                continue
            if (scanned + denied + unavailable + disappeared >= PROC_LIMIT or
                    time.monotonic() - started > PROC_TIME_LIMIT or bytes_read >= MAP_TOTAL_LIMIT):
                capped = True
                break
            result = read_file(proc / "maps", min(MAP_LIMIT, MAP_TOTAL_LIMIT - bytes_read))
            if result.status == "missing":
                disappeared += 1
                continue
            if result.status == "denied":
                denied += 1
                continue
            if result.status != "ok":
                unavailable += 1
                continue
            bytes_read += len(result.data)
            scanned += 1
            paths = deleted_paths(result.text)
            if paths:
                affected_total += 1
                if len(affected) < AFFECTED_LIMIT:
                    affected.append({"pid": int(proc.name), "paths": paths[:PATHS_LIMIT],
                                     "paths_truncated": len(paths) > PATHS_LIMIT})
    except OSError:
        unavailable += 1
    complete = not capped and not denied and not unavailable and bool(scanned)
    evidence = {
        "scanned": scanned, "denied": denied, "unavailable": unavailable,
        "disappeared": disappeared, "scan_capped": capped, "complete": complete,
        "affected_count": affected_total,
        "affected": sorted(affected, key=lambda row: row["pid"]),
        "affected_truncated": affected_total > len(affected),
    }
    state = "warn" if affected_total else "pass" if complete else "unknown"
    message = ("Deleted file-backed mappings observed" if affected_total else
               "No deleted file-backed mappings observed in readable processes" if complete else
               "Process mapping visibility incomplete")
    return [finding("processes.deleted", state, message, evidence,
                    "Deleted mappings are not necessarily stale libraries; inspect affected processes.")]


def unescape_mount(value):
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), value)


def parse_mountinfo(raw):
    records, invalid = [], 0
    for line in raw.splitlines():
        left, separator, right = line.partition(" - ")
        fields, fs = left.split(), right.split()
        if not separator or len(fields) < 6 or len(fs) < 3:
            invalid += 1
            continue
        records.append({"root": unescape_mount(fields[3]), "target": unescape_mount(fields[4]),
                        "fstype": fs[0]})
    return records, invalid


def parse_fstab(raw):
    required, skipped, invalid = set(), 0, 0
    for line in raw.splitlines():
        fields = line.split("#", 1)[0].split()
        if not fields:
            continue
        if len(fields) < 4:
            invalid += 1
            continue
        _, target, kind, options = fields[:4]
        if kind in {"swap", "autofs"} or set(options.split(",")) & {
                "noauto", "nofail", "x-systemd.automount", "_netdev"}:
            skipped += 1
            continue
        target = unescape_mount(target)
        if not target.startswith("/"):
            invalid += 1
        else:
            required.add(target)
    return sorted(required), skipped, invalid


def storage():
    fstab, mounts = read("/etc/fstab"), read("/proc/self/mountinfo")
    if fstab is None or mounts is None:
        return [finding("storage.mounts", "unknown", "Mount inventory unavailable")]
    records, invalid_mounts = parse_mountinfo(mounts)
    required, skipped, invalid_fstab = parse_fstab(fstab)
    active = {record["target"] for record in records}
    missing = sorted(set(required) - active)
    evidence = {"required": required, "missing": missing, "skipped": skipped,
                "invalid_fstab_rows": invalid_fstab, "invalid_mount_rows": invalid_mounts}
    if not records or invalid_mounts or invalid_fstab:
        return [finding("storage.mounts", "unknown", "Mount or fstab inventory incomplete", evidence)]
    if not required:
        # No eligible entries is not a tested positive assertion.
        return [finding("storage.mounts", "info", "No required fstab mount targets to evaluate",
                        evidence, kind="inventory")]
    return [finding("storage.mounts", "warn" if missing else "pass",
                    "Configured mount targets absent" if missing else "Required fstab targets observed",
                    evidence, "Inspect findmnt and mount units; this checks targets, not source identity, "
                    "filesystem integrity or host namespaces.")]


def parse_selinux_config(raw):
    for line in (raw or "").splitlines():
        match = re.match(r"^\s*SELINUX\s*=\s*([a-zA-Z]+)\s*(?:#.*)?$", line, re.I)
        if match:
            return match.group(1).casefold()
    return None


def security():
    live = read("/sys/fs/selinux/enforce", 64)
    expected = parse_selinux_config(read("/etc/selinux/config"))
    actual = {"1": "enforcing", "0": "permissive"}.get((live or "").strip())
    via = "selinuxfs" if actual else None
    if actual is None:
        result = command("getenforce")
        state = result.stdout.casefold()
        if result.ok and state in ("enforcing", "permissive", "disabled"):
            actual, via = state, "getenforce"
    evidence = {"runtime": actual, "configured": expected, "source": via}
    advice = "This checks consistency only, not whether the selected policy or mode is secure."
    if actual is None or expected not in ("enforcing", "permissive", "disabled"):
        return [finding("security.selinux", "unknown", "SELinux runtime or valid configuration unavailable",
                        evidence, advice)]
    return [finding("security.selinux", "pass" if actual == expected else "warn",
                    "SELinux runtime/configuration agree" if actual == expected else
                    "SELinux runtime/configuration differ", evidence, advice)]


def parse_listeners(output):
    listeners, invalid = set(), 0
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 6 or fields[0].casefold() not in ("tcp", "udp", "tcp6", "udp6"):
            invalid += 1
            continue
        # Discard volatile receive/send queue sizes and remote wildcard.
        listeners.add((fields[0].casefold(), fields[4]))
    return [{"transport": transport, "local": local} for transport, local in sorted(listeners)], invalid


def networking():
    sockets = command("ss", "-H", "-lntu")
    firewall = command("firewall-cmd", "--state")
    state = firewall.stdout.casefold()
    if state not in ("running", "not running"):
        state = None
    if not sockets.ok:
        return [finding("networking.visibility", "unknown", "Listening socket inventory unavailable",
                        {"query_status": command_status(sockets), "firewalld": state}, kind="inventory")]
    listeners, invalid = parse_listeners(sockets.stdout)
    return [finding("networking.visibility", "unknown" if invalid else "info",
                    "Socket inventory collected; firewall reachability not established" if not invalid else
                    "Listening socket inventory partially parsed",
                    {"listeners": listeners, "invalid_rows": invalid, "firewalld": state},
                    "Listener presence does not establish external reachability or firewall policy.",
                    kind="inventory")]


def inventory_fingerprint(lines):
    serialized = "\n".join(sorted(lines)).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


def packages():
    manager = package_manager()
    if manager == "rpm":
        result = command("rpm", "-qa", "--qf", r"%{NAME}\t%{EPOCHNUM}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n")
        records = [line for line in result.stdout.splitlines() if line.strip()] if result.ok else []
        if result.ok and all(len(line.split("\t")) == 4 for line in records):
            return [finding("packages.inventory", "info", "RPM package inventory collected",
                            {"manager": "rpm", "count": len(records), "fingerprint": inventory_fingerprint(records)},
                            "Package inventory is not a file-integrity or RPM database audit.", kind="inventory")]
        return [finding("packages.inventory", "unknown", "RPM package inventory unavailable",
                        {"manager": "rpm", "query_status": command_status(result)}, kind="inventory")]
    if manager == "deb":
        result = command("dpkg-query", "-W", "-f=" + r"${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\n")
        rows = [line for line in result.stdout.splitlines() if line.strip()] if result.ok else []
        valid = result.ok and all(len(line.split("\t")) == 4 for line in rows)
        records = [line for line in rows if line.split("\t", 1)[0].strip().startswith("ii")] if valid else []
        findings = [finding("packages.inventory", "info" if valid else "unknown",
                            "Debian package inventory collected" if valid else "Debian package inventory unavailable",
                            {"manager": "deb", "count": len(records) if valid else None,
                             "fingerprint": inventory_fingerprint(records) if valid else None},
                            kind="inventory")]
        audit = command("dpkg", "--audit")
        if audit.status != "ok":
            state = "unknown"
        elif audit.stdout:
            state = "warn"
        elif audit.returncode != 0:
            state = "unknown"
        else:
            state = "pass"
        findings.append(finding("packages.audit", state,
                                "dpkg audit reported package issues" if state == "warn" else
                                "dpkg audit reported no issues" if state == "pass" else "dpkg audit unavailable",
                                {"output": audit.stdout.splitlines(), "query_status": command_status(audit)},
                                "Review the package manager's reported issues; no package changes are made."))
        return findings
    return [finding("packages.inventory", "unknown", "Package manager could not be determined",
                    kind="inventory")]


def cgroup_membership(raw):
    for line in raw.splitlines():
        if line.startswith("0::"):
            value = line[3:]
            path = pathlib.PurePosixPath(value)
            if path.is_absolute() and ".." not in path.parts:
                return path
    return None


def cgroup_location(membership, mountinfo):
    path = cgroup_membership(membership)
    if path is None:
        return None
    records, invalid = parse_mountinfo(mountinfo)
    candidates = []
    for record in records:
        if record["fstype"] != "cgroup2":
            continue
        root = pathlib.PurePosixPath(record["root"])
        target = pathlib.Path(record["target"])
        if not root.is_absolute() or ".." in root.parts or not target.is_absolute():
            continue
        try:
            relative = path.relative_to(root)
        except ValueError:
            continue
        candidates.append((len(root.parts), root, target, target.joinpath(*relative.parts)))
    if not candidates or invalid:
        return None
    # Prefer the mount which exposes the longest possible ancestor chain.
    _, root, mountpoint, group = min(candidates, key=lambda item: (item[0], str(item[2])))
    return root, mountpoint, group


def parse_memory_value(raw):
    if raw is None:
        return None
    try:
        value = int(raw.strip())
        return value if value >= 0 else None
    except ValueError:
        return None


def memory_check(membership, mountinfo, reader=read_file):
    location = cgroup_location(membership, mountinfo)
    if location is None:
        return finding("resources.memory", "unknown", "Visible cgroup v2 mount/membership could not be resolved")
    root, mountpoint, group = location
    visible_full = str(root) == "/"
    records, problems = [], []
    path = group
    while True:
        logical = str(root.joinpath(*path.relative_to(mountpoint).parts))
        usage = reader(path / "memory.current", 128)
        limit = reader(path / "memory.max", 128)
        # The global v2 root is exempt from memory.max. A missing limit
        # there is not an unreadable non-root limit.
        if path == mountpoint and visible_full and limit.status == "missing":
            records.append({"cgroup": logical, "status": "root_exempt", "current": None,
                            "limit": None, "utilization_percent": None})
        else:
            current = parse_memory_value(usage.text)
            raw_limit = (limit.text or "").strip()
            maximum = None if raw_limit == "max" else parse_memory_value(raw_limit)
            known = usage.status == limit.status == "ok" and current is not None and (
                raw_limit == "max" or maximum is not None)
            if not known:
                records.append({"cgroup": logical, "status": "unavailable", "current": current,
                                "limit": None, "utilization_percent": None})
                problems.append(logical)
            else:
                percentage = round(100 * current / maximum, 2) if maximum else None
                records.append({"cgroup": logical, "status": "unlimited" if maximum is None else "limited",
                                "current": current, "limit": maximum, "utilization_percent": percentage})
        if path == mountpoint:
            break
        path = path.parent
    high = [record["cgroup"] for record in records if record["status"] == "limited" and
            (record["limit"] == 0 or record["current"] * 100 >= record["limit"] * MEMORY_WARNING_PERCENT)]
    complete = visible_full and not problems
    evidence = {"ancestors": records, "visible_mount_root": str(root), "complete": complete,
                "unavailable_ancestors": problems, "high_usage_ancestors": high,
                "threshold_percent": MEMORY_WARNING_PERCENT}
    state = "warn" if high else "pass" if complete else "unknown"
    message = ("Visible cgroup memory usage at or above threshold, or zero limit" if high else
               "Visible cgroup memory limits within threshold" if complete else
               "Cgroup memory ancestor coverage incomplete")
    return finding("resources.memory", state, message, evidence,
                   "Ancestor usage includes its subtree; hidden host-side ancestors may exist outside a namespace.")


def resources():
    membership = read("/proc/self/cgroup")
    mountinfo = read("/proc/self/mountinfo")
    if membership is None or mountinfo is None:
        return [finding("resources.memory", "unknown", "Cgroup mount or membership unavailable")]
    return [memory_check(membership, mountinfo, read_file)]


def persistence():
    result = command("systemctl", "list-unit-files", "--type=service", "--state=enabled",
                     "--no-legend", "--no-pager", "--plain")
    if not result.ok:
        return [finding("persistence.services", "unknown", "Enabled service inventory unavailable",
                        {"query_status": command_status(result)}, kind="inventory")]
    units, invalid = parse_units(result.stdout, True)
    return [finding("persistence.services", "unknown" if invalid else "info",
                    "Enabled service inventory collected; enabled does not imply active",
                    {"units": units, "invalid_rows": invalid}, kind="inventory")]


def configuration():
    files = {}
    for path in CONFIG_PATHS:
        result = read_file(path)
        files[path] = {"status": result.status,
                       "sha256": hashlib.sha256(result.data).hexdigest() if result.status == "ok" else None}
    complete = all(item["status"] in ("ok", "missing") for item in files.values())
    return [finding("configuration.hashes", "info" if complete else "unknown",
                    "Selected configuration fingerprints collected" if complete else
                    "Selected configuration fingerprint inventory incomplete",
                    {"files": files, "complete": complete},
                    "Fingerprints cover selected files only; a baseline is required to assess drift.",
                    kind="inventory")]


COLLECTORS = {fn.__name__: fn for fn in (kernel, systemd, processes, storage, security, networking,
                                        packages, resources, persistence, configuration)}
INVENTORY_COLLECTORS = {"networking", "packages", "persistence", "configuration"}


def collect(names):
    selected = list(dict.fromkeys(names))
    findings = []
    for name in selected:
        try:
            findings.extend(COLLECTORS[name]())
        except (OSError, ValueError, OverflowError) as exc:
            kind = "inventory" if name in INVENTORY_COLLECTORS else "assertion"
            findings.append(finding(name + ".error", "unknown", f"Collector could not complete: {exc}",
                                    kind=kind))
    return build_report(findings, selected)
