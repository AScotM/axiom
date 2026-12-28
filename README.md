# Axiom 2.0.0

Axiom is a read-only Linux system consistency auditor. It collects local operating
system evidence, evaluates selected consistency assertions and compares known
evidence against a saved baseline.

Python 3.10+ standard library. GPL-3.0-or-later. No third-party Python packages,
network services or automatic remediation are required.

## Usage

```bash
python3 main.py --dashboard
python3 main.py --explain
python3 main.py --only kernel systemd storage security resources
python3 main.py --format json
python3 main.py --self-test
```

Axiom runs without root privileges. Results depend on the permissions, system
services and namespaces visible to the invoking process. Missing evidence is
reported explicitly rather than assumed healthy. For more complete visibility,
run in an appropriately authorized host context.

## Collectors

| Collector | Evidence and evaluation |
| --- | --- |
| `kernel` | Running release versus RPM capability/providers and known kernel packages, or installed Debian kernel images. Not a newest-kernel test. |
| `systemd` | Failed units visible to the system manager. |
| `processes` | Deleted file-backed mappings in readable process maps (excluding ordinary memfd and SysV shared-memory mappings). |
| `storage` | Required fstab mount targets versus current mount namespace; optional, automount, network-dependent and swap entries are skipped. |
| `security` | SELinux runtime mode versus valid configured mode. Agreement does not establish secure policy. |
| `networking` | Listening TCP/UDP endpoints and available firewalld state; informational only. |
| `packages` | RPM or Debian installed package inventory count and deterministic fingerprint; Debian also runs `dpkg --audit`. |
| `resources` | cgroup-v2 memory usage versus hard limits at the current cgroup and visible ancestors; warning at 90% or a zero-byte limit. |
| `persistence` | Enabled systemd service inventory; informational only. |
| `configuration` | SHA-256 fingerprints of selected configuration files and explicit file availability. |

RPM support includes Fedora/RHEL-family kernel packages and alternative
providers such as Oracle UEK. Detection uses the OS release or available package
tools. Other distributions and unusual kernel packaging are best effort.

## Assertions, inventory and coverage

- **PASS**: an evaluated assertion agrees with its expected condition.
- **WARN**: an observed inconsistency or condition merits investigation.
- **FAIL**: supported severity for a failed assertion; current collectors
  generally produce warnings rather than definitive failures.
- **UNKNOWN**: evidence is unavailable or insufficient.
- **INFO**: available informational inventory, not a positive assertion.

Every evaluated assertion contributes 1 for pass, 0.5 for warn or 0 for fail.
The evaluated score is their mean multiplied by 100. A complete consistency
score is issued only when all assertions in the selected scope are evaluated.
With incomplete coverage, the report shows the evaluated-only score separately.
No evaluated assertions means no score.

Assertion coverage = evaluated assertions / total assertions. Inventory
availability is reported separately. An empty scope (for example, configuration
inventory alone) has no assertion coverage or score. A storage collector with
no required fstab targets is informational, not an automatic pass.

These are measures of the checks Axiom actually carries out, not measures of
overall system security or completeness of an entire Linux host. A warning can
be supported by partial evidence; its explanation records that limitation.

## Audit policy and automation

```bash
python3 main.py --audit --format json
python3 main.py --audit --min-coverage 60
python3 main.py --min-coverage 80
python3 main.py --watch --interval 10 --count 3 --format json
```

By default, `--audit` requires 100% assertion coverage and no warnings or
failures. `--min-coverage PERCENT` adjusts the threshold; it can also be used
alone to enforce coverage without failing on warnings. A threshold of 0
explicitly disables the coverage requirement. Inventory availability is not part
of this policy. In watch mode each cycle counts toward the final exit status,
and the delay is measured after each collection. Watch JSON output is JSON
Lines: one complete object per cycle. A count of 0 means continuous collection.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Report completed and any requested policy passed. |
| 1 | Audit/coverage policy failed, known drift found with `--fail-on-drift`, or tests failed. |
| 2 | Invalid input, snapshot or execution error. |
| 130 / 143 | Interrupted by SIGINT / SIGTERM. |
| 141 | Output pipe closed. |

## Baselines and drift

```bash
python3 main.py --snapshot baseline.json
python3 main.py --compare baseline.json --explain
python3 main.py --compare baseline.json --fail-on-drift --format json
python3 main.py --compare baseline.json --snapshot current.json
```

Snapshots use schema 2, a canonical report SHA-256 fingerprint and an atomic,
owner-readable/writable file replacement. Axiom reads original schema-1
snapshots for supported comparisons. The baseline must belong to the same
hostname. It cannot be overwritten by the same comparison invocation.
Fingerprints detect accidental changes; they are not signatures or proof of
authenticity. Use trusted baselines and protect the snapshot directory.

Comparison distinguishes known state/evidence drift from evidence-availability
transitions. Shared, comparable evidence includes kernel release and package
providers/inventory, failed or enabled units, deleted mapping paths where
complete, mount targets, SELinux modes, socket endpoints, package inventory
fingerprints, visible cgroup hard limits and selected file fingerprints.
Transient queue sizes, process IDs, memory usage values and timestamps alone
do not cause drift. Unknown-to-known transitions are not treated as repairs;
checks absent from one report due to a scope change are listed separately.
Legacy snapshots may lack comparable evidence for newly introduced fields.
No detected drift does not prove that the entire system is unchanged.

Configuration fingerprints cover only:

- `/etc/fstab`
- `/etc/selinux/config`
- `/etc/ssh/sshd_config`
- `/etc/sysctl.conf`

Missing files are distinguished from unreadable files. Files added or removed
between known snapshots are reported along with changes to readable contents.
Axiom does not capture their contents.

## Operational limits

- No changes to services, kernel settings, packages, mounts or firewall rules.
  Only explicit snapshot requests write a file.
- Local command execution is shell-free, with a 15-second timeout and a combined
  4 MiB output cap per command. General file reads are limited to 1 MiB;
  snapshots are limited to 16 MiB.
- Process collection is bounded to 4,096 PIDs, 2 MiB per map, 64 MiB total
  readable mapping data and a best-effort five-second scanning window. Evidence
  contains at most 100 affected processes and 20 paths per process; truncation
  is explicit. Processes may disappear during collection.
- cgroup-v2 memory checks cover visible ancestors only. Container namespaces can
  hide host-side limits. cgroup-v1 hierarchy, swap and pressure are not audited.
- Package inventory does not validate RPM database integrity or installed file
  checksums. Listener inventory does not determine firewall reachability.
- Checks are point-in-time observations, not an atomic system-wide snapshot.
  Reports can contain hostnames, process paths, network endpoints and package
  metadata. Review before sharing.

## Source layout

- `main.py` — command-line interface, rendering and policy.
- `core.py` — finding model, scoring and bounded local I/O.
- `collectors.py` — Linux collectors and parsers.
- `snapshots.py` — snapshot validation, storage and drift comparison.
- `test_axiom.py` — standard-library regression suite.

```bash
python3 -m unittest -v
```

## Changes since 1.0.0

- Explicit assertion coverage and informational inventory.
- Strict coverage policy, cumulative watch status and drift exit policy.
- RPM capability and alternative-kernel support, normalized package inventory,
  and cgroup-v2 visible-ancestor checks.
- Bounded reads, command output and process scans; normalized evidence.
- Validated snapshots, backwards-compatible loading and semantic comparisons.
- Modular source code and expanded automated tests.

## License

GNU General Public License, version 3 or later. See [LICENSE](LICENSE).
