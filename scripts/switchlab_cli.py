#!/usr/bin/env python3
"""Interactive and CLI Docker launcher for Switch Lab (Python 3 stdlib only)."""

from __future__ import annotations

import argparse
import inspect
import ipaddress
import os
import platform
import socket
import sqlite3
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
ENV_FILENAME = ".env"
OVERRIDE_FILENAME = "compose.multi.override.yaml"
DEFAULT_COMPOSE_FILE = "compose.yaml"
HOST_COMPOSE_FILE = "compose.host.yaml"
BRIDGE_COMPOSE_FILE = f"{DEFAULT_COMPOSE_FILE}:{OVERRIDE_FILENAME}"
DEFAULT_DATA_DIR = "./data"
DEFAULT_KEY_DIR = "./secrets"
DEFAULT_CONTAINER_UID = 10001
DEFAULT_CONTAINER_GID = 10001

VALID_RESTART_POLICIES = ("no", "unless-stopped")
Runner = Callable[..., int]


@dataclass(frozen=True)
class SwitchMapping:
    index: int
    host_ip: str
    host_snmp_port: int
    container_snmp_port: int
    host_coa_port: int
    container_coa_port: int
    management_ip: str
    uses_base_compose: bool = False


def default_runner(cmd: Sequence[str], cwd: Path, env: dict[str, str] | None = None) -> int:
    try:
        run_env = {**os.environ, **env} if env else None
        completed = subprocess.run(list(cmd), cwd=str(cwd), env=run_env, check=False)
        return int(completed.returncode)
    except FileNotFoundError:
        exe = cmd[0] if cmd else "command"
        print(f"Error: '{exe}' was not found in PATH.", file=sys.stderr)
        return 1


def detect_local_ipv4() -> str:
    """Best-effort local IPv4 detection without sending network traffic."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 80))
        ip = sock.getsockname()[0]
        parsed = ipaddress.IPv4Address(ip)
        if not parsed.is_loopback and not parsed.is_unspecified:
            return str(parsed)
    except OSError:
        pass
    finally:
        sock.close()
    return "127.0.0.1"


def parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key:
            values[key] = val
    return values


def render_updated_env(
    existing_text: str | None,
    updates: dict[str, str],
    *,
    remove_keys: Iterable[str] = (),
) -> str:
    """Update or remove key=value pairs in .env text while preserving comments and unrelated keys."""
    lines = existing_text.splitlines() if existing_text is not None else []
    remaining = dict(updates)
    to_remove = set(remove_keys) - set(updates)
    out_lines: list[str] = []
    seen_updated: set[str] = set()

    for raw_line in lines:
        stripped = raw_line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key = stripped.split("=", 1)[0].strip()
            if key in to_remove:
                continue
            if key in remaining:
                out_lines.append(f"{key}={remaining.pop(key)}")
                seen_updated.add(key)
                continue
            if key in seen_updated:
                continue
        out_lines.append(raw_line)

    for key, val in remaining.items():
        out_lines.append(f"{key}={val}")

    return "\n".join(out_lines) + "\n" if out_lines else ""


def update_env_file(
    env_path: Path,
    updates: dict[str, str],
    *,
    remove_keys: Iterable[str] = (),
    dry_run: bool = False,
) -> str:
    existing = env_path.read_text(encoding="utf-8") if env_path.exists() else None
    rendered = render_updated_env(existing, updates, remove_keys=remove_keys)
    if not dry_run:
        env_path.write_text(rendered, encoding="utf-8")
    return rendered


def detect_mode(env_values: dict[str, str]) -> str:
    compose_file = env_values.get("COMPOSE_FILE", DEFAULT_COMPOSE_FILE)
    parts = [p.strip() for p in compose_file.replace(";", ":").split(":") if p.strip()]
    if HOST_COMPOSE_FILE in parts:
        return "Multi-switch (host)"
    if OVERRIDE_FILENAME in parts:
        return "Multi-switch (bridge)"
    return "Single switch"


def validate_ipv4(value: str, label: str = "IP address") -> str:
    text = value.strip()
    try:
        return str(ipaddress.IPv4Address(text))
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"Invalid {label}: {value!r}") from exc


def validate_port(value: int | str, label: str = "port") -> int:
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid {label}: {value!r}") from exc
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid {label} (must be 1-65535): {port}")
    return port


def validate_restart(value: str) -> str:
    policy = value.strip()
    if policy not in VALID_RESTART_POLICIES:
        choices = ", ".join(VALID_RESTART_POLICIES)
        raise ValueError(f"Invalid restart policy {value!r}; choose from: {choices}")
    return policy


def parse_host_ips(raw: str) -> list[str]:
    """Parse comma-separated IPv4/prefix entries for host-network secondary IPs."""
    entries: list[str] = []
    for item in raw.split(","):
        token = item.strip()
        if not token:
            continue
        if "/" not in token:
            raise ValueError(f"Host IP must include CIDR prefix (e.g. 192.0.2.11/24): {token!r}")
        try:
            iface = ipaddress.IPv4Interface(token)
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError) as exc:
            raise ValueError(f"Invalid IPv4/prefix entry: {token!r}") from exc
        entries.append(str(iface))
    return entries


def parse_bridge_ips(raw: str) -> list[str]:
    """Parse comma-separated IPv4 addresses (optional /prefix stripped) for bridge mode."""
    ips: list[str] = []
    seen: set[str] = set()
    for item in raw.split(","):
        token = item.strip()
        if not token:
            continue
        try:
            ip = str(ipaddress.IPv4Interface(token).ip if "/" in token else ipaddress.IPv4Address(token))
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError) as exc:
            raise ValueError(f"Invalid IPv4 address: {token!r}") from exc
        if ip not in seen:
            seen.add(ip)
            ips.append(ip)
    if not ips:
        raise ValueError("Provide at least one IPv4 address.")
    return ips


def build_bridge_mappings(
    *,
    bind: str,
    ips: Sequence[str] | None,
    count: int | None,
    base_snmp_port: int,
    base_coa_port: int,
) -> list[SwitchMapping]:
    mappings: list[SwitchMapping] = []
    # compose.yaml always binds container UDP 161 and 3799 on SWITCHLAB_BIND_ADDRESS.
    used_container_udp: set[int] = {161, 3799}

    if ips:
        offset = 0
        for idx, ip in enumerate(ips, start=1):
            if ip == bind:
                mappings.append(
                    SwitchMapping(
                        index=idx,
                        host_ip=ip,
                        host_snmp_port=161,
                        container_snmp_port=161,
                        host_coa_port=3799,
                        container_coa_port=3799,
                        management_ip=ip,
                        uses_base_compose=True,
                    )
                )
            else:
                c_snmp = validate_port(base_snmp_port + offset, "SNMP container port")
                c_coa = validate_port(base_coa_port + offset, "CoA container port")
                if c_snmp in used_container_udp or c_coa in used_container_udp or c_snmp == c_coa:
                    raise ValueError(
                        f"Container UDP port collision ({c_snmp}/{c_coa}); adjust --base-snmp-port or --base-coa-port."
                    )
                used_container_udp.update((c_snmp, c_coa))
                mappings.append(
                    SwitchMapping(
                        index=idx,
                        host_ip=ip,
                        host_snmp_port=161,
                        container_snmp_port=c_snmp,
                        host_coa_port=3799,
                        container_coa_port=c_coa,
                        management_ip=ip,
                        uses_base_compose=False,
                    )
                )
                offset += 1
        return mappings

    if count is None or count < 1:
        raise ValueError("Switch count must be at least 1.")

    used_host_udp: set[int] = set()
    for idx in range(count):
        host_snmp = validate_port(base_snmp_port + idx, "SNMP port")
        host_coa = validate_port(base_coa_port + idx, "CoA port")
        if host_snmp in used_host_udp or host_coa in used_host_udp or host_snmp == host_coa:
            raise ValueError(
                f"Host UDP port collision ({host_snmp}/{host_coa}); adjust --base-snmp-port or --base-coa-port."
            )
        used_host_udp.update((host_snmp, host_coa))

        if idx == 0:
            # Switch 1 uses compose.yaml's base ports (SWITCHLAB_SNMP_PORT -> 161, SWITCHLAB_COA_PORT -> 3799)
            # so Docker does not also try to bind privileged host UDP 161 when unprivileged ports are chosen.
            mappings.append(
                SwitchMapping(
                    index=1,
                    host_ip=bind,
                    host_snmp_port=host_snmp,
                    container_snmp_port=161,
                    host_coa_port=host_coa,
                    container_coa_port=3799,
                    management_ip=bind,
                    uses_base_compose=True,
                )
            )
        else:
            if host_snmp in used_container_udp or host_coa in used_container_udp:
                raise ValueError(
                    f"Container UDP port collision ({host_snmp}/{host_coa}); adjust --base-snmp-port or --base-coa-port."
                )
            used_container_udp.update((host_snmp, host_coa))
            mappings.append(
                SwitchMapping(
                    index=idx + 1,
                    host_ip=bind,
                    host_snmp_port=host_snmp,
                    container_snmp_port=host_snmp,
                    host_coa_port=host_coa,
                    container_coa_port=host_coa,
                    management_ip=bind,
                    uses_base_compose=False,
                )
            )
    return mappings


def render_bridge_override_yaml(mappings: Sequence[SwitchMapping], *, use_bind_env: bool) -> str:
    """Render valid Docker Compose v2 override YAML for bridge multi-switch mode."""
    lines = [
        "# Generated by switchlab setup-bridge (gitignored).",
        "# Re-run `./switchlab.sh setup` or `./switchlab.sh reset` to update or remove.",
        "services:",
        "  switchlab:",
        "    environment:",
        '      SWITCHLAB_SNMP_LISTEN_PORT: ""',
        '      SWITCHLAB_COA_LISTEN_PORT: ""',
    ]

    port_entries: list[tuple[int, int, str]] = []
    for m in mappings:
        if m.uses_base_compose:
            continue
        host_expr = "${SWITCHLAB_BIND_ADDRESS:-127.0.0.1}" if use_bind_env else m.host_ip
        port_entries.append((m.container_snmp_port, m.host_snmp_port, host_expr))
        port_entries.append((m.container_coa_port, m.host_coa_port, host_expr))

    if port_entries:
        lines.append("    ports:")
        for target, published, host_expr in port_entries:
            lines.extend(
                [
                    f"      - target: {target}",
                    f'        published: "{published}"',
                    f'        host_ip: "{host_expr}"',
                    "        protocol: udp",
                ]
            )

    return "\n".join(lines) + "\n"


def format_bridge_cheat_sheet(mappings: Sequence[SwitchMapping], bind: str, http_port: int) -> str:
    lines = [
        f"UI: http://{bind}:{http_port}",
        "Topology switch settings (SNMP / CoA):",
        f"  {'Switch':<8} {'Host SNMP':<22} {'Listen IP':<11} {'Listen Port':<13} {'CoA Port':<10} {'Management IP'}",
    ]
    for m in mappings:
        host_snmp = f"{m.host_ip}:{m.host_snmp_port}"
        lines.append(
            f"  {'sw' + str(m.index):<8} {host_snmp:<22} {'0.0.0.0':<11} {m.container_snmp_port:<13} "
            f"{m.container_coa_port:<10} {m.management_ip}"
        )
    return "\n".join(lines)


def format_host_network_guide(
    *,
    bind: str,
    http_port: int,
    iface: str | None,
    ips: Sequence[str],
) -> str:
    lines = [
        f"UI: http://{bind}:{http_port}",
        "Host UDP 161 sysctl (allows non-root container user to bind UDP 161):",
        "  echo 'net.ipv4.ip_unprivileged_port_start=161' | sudo tee /etc/sysctl.d/99-switchlab.conf",
        "  sudo sysctl --system",
    ]
    if iface and ips:
        lines.append(f"Temporary secondary IPs on {iface}:")
        for cidr in ips:
            lines.append(f"  sudo ip addr add {cidr} dev {iface}")
        lines.append("Persistent Debian snippet (/etc/network/interfaces.d/switchlab-ips):")
        for cidr in ips:
            lines.append(f"  iface {iface} inet static")
            lines.append(f"      address {cidr}")
        lines.append("Topology switch settings (UDP 161 on each IP):")
        for idx, cidr in enumerate(ips, start=1):
            ip_only = str(ipaddress.IPv4Interface(cidr).ip)
            lines.append(f"  sw{idx:<6} Listen: {ip_only}:161   Management IP: {ip_only}")
    return "\n".join(lines)


def apply_host_network(
    *,
    iface: str | None,
    ips: Sequence[str],
    repo_root: Path,
    runner: Runner,
) -> int:
    if platform.system().lower() != "linux":
        print("Error: --apply-host is only supported on Linux.", file=sys.stderr)
        return 1

    rc = runner(["sudo", "sysctl", "-w", "net.ipv4.ip_unprivileged_port_start=161"], repo_root)
    if rc != 0:
        return rc

    if iface and ips:
        for cidr in ips:
            rc = runner(["sudo", "ip", "addr", "replace", cidr, "dev", iface], repo_root)
            if rc != 0:
                return rc
    return 0


def _non_root_id(raw: str, default: int) -> int:
    try:
        value = int(raw.strip())
        return value if value > 0 else default
    except ValueError:
        return default


def _resolve_host_dir(repo_root: Path, raw_path: str) -> Path:
    path = Path(raw_path)
    return path if path.is_absolute() else repo_root / path


def ensure_host_storage(
    repo_root: Path,
    env_values: dict[str, str],
    *,
    dry_run: bool = False,
) -> dict[str, str]:
    """Create host bind-mount data/secrets directories and return non-root UID/GID overrides."""
    data_raw = env_values.get("SWITCHLAB_DATA_DIR") or os.environ.get("SWITCHLAB_DATA_DIR") or DEFAULT_DATA_DIR
    key_raw = env_values.get("SWITCHLAB_KEY_DIR") or os.environ.get("SWITCHLAB_KEY_DIR") or DEFAULT_KEY_DIR
    data_dir = _resolve_host_dir(repo_root, data_raw)
    key_dir = _resolve_host_dir(repo_root, key_raw)

    if not dry_run:
        data_dir.mkdir(parents=True, exist_ok=True)
        key_dir.mkdir(parents=True, exist_ok=True)

    if not (hasattr(os, "getuid") and hasattr(os, "getgid")):
        return {}

    if not dry_run:
        os.chmod(key_dir, 0o700)

    host_uid = os.getuid()
    host_gid = os.getgid()
    existing_uid = (env_values.get("SWITCHLAB_UID") or os.environ.get("SWITCHLAB_UID") or "").strip()
    existing_gid = (env_values.get("SWITCHLAB_GID") or os.environ.get("SWITCHLAB_GID") or "").strip()
    extra_env: dict[str, str] = {}

    if host_uid != 0:
        if not existing_uid:
            extra_env["SWITCHLAB_UID"] = str(host_uid)
        if not existing_gid:
            extra_env["SWITCHLAB_GID"] = str(host_gid)
        return extra_env

    # Never run the container as root; keep a non-root UID:GID (default 10001:10001).
    target_uid = _non_root_id(existing_uid, DEFAULT_CONTAINER_UID)
    target_gid = _non_root_id(existing_gid, DEFAULT_CONTAINER_GID)
    if not dry_run:
        os.chown(data_dir, target_uid, target_gid)
        os.chown(key_dir, target_uid, target_gid)
        os.chmod(key_dir, 0o700)
    if existing_uid != str(target_uid):
        extra_env["SWITCHLAB_UID"] = str(target_uid)
    if existing_gid != str(target_gid):
        extra_env["SWITCHLAB_GID"] = str(target_gid)
    return extra_env


def _setup_uid_env_changes(existing: dict[str, str]) -> tuple[dict[str, str], tuple[str, ...]]:
    if not (hasattr(os, "getuid") and hasattr(os, "getgid")):
        return {}, ()
    host_uid = os.getuid()
    host_gid = os.getgid()
    if host_uid != 0:
        return {"SWITCHLAB_UID": str(host_uid), "SWITCHLAB_GID": str(host_gid)}, ()
    # Running setup as root keeps the default non-root container UID/GID (10001:10001).
    remove: list[str] = []
    if existing.get("SWITCHLAB_UID", "").strip() == "0":
        remove.append("SWITCHLAB_UID")
    if existing.get("SWITCHLAB_GID", "").strip() == "0":
        remove.append("SWITCHLAB_GID")
    return {}, tuple(remove)


def _invoke_runner(runner: Runner, cmd: Sequence[str], cwd: Path, env: dict[str, str] | None = None) -> int:
    if env:
        params = inspect.signature(runner).parameters
        if "env" in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
            return runner(cmd, cwd, env=env)
    return runner(cmd, cwd)


def run_compose(repo_root: Path, compose_args: Sequence[str], runner: Runner) -> int:
    extra_env: dict[str, str] | None = None
    if compose_args and compose_args[0] == "up":
        env_values = parse_env_file(repo_root / ENV_FILENAME)
        extra_env = ensure_host_storage(repo_root, env_values) or None
    return _invoke_runner(runner, ["docker", "compose", *compose_args], repo_root, env=extra_env)


def _is_same_path(first: Path, second: Path) -> bool:
    try:
        return os.path.samefile(first, second)
    except OSError:
        return first.resolve() == second.resolve()


def _resolve_cli_script(repo_root: Path) -> Path:
    candidate = repo_root / "scripts" / "switchlab_cli.py"
    if candidate.is_file():
        return candidate.resolve()
    return Path(__file__).resolve()


def _run_git_capture(args: Sequence[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _head_sha(repo_root: Path) -> str:
    try:
        res = _run_git_capture(["rev-parse", "HEAD"], repo_root)
    except FileNotFoundError:
        return ""
    return res.stdout.strip() if res.returncode == 0 else ""


def do_update(*, repo_root: Path, runner: Runner, force: bool = False) -> int:
    if not repo_root.is_dir():
        print(f"Error: repository directory not found: {repo_root}.", file=sys.stderr)
        return 1

    try:
        top = _run_git_capture(["rev-parse", "--show-toplevel"], repo_root)
    except FileNotFoundError:
        print("Error: 'git' was not found in PATH. Install Git to use update.", file=sys.stderr)
        return 1

    if top.returncode != 0 or not top.stdout.strip():
        detail = top.stderr.strip()
        suffix = f" ({detail})" if detail else ""
        print(f"Error: {repo_root} is not a Git repository{suffix}.", file=sys.stderr)
        return 1

    toplevel = Path(top.stdout.strip())
    if not _is_same_path(toplevel, repo_root):
        print(
            f"Error: {repo_root} is not the root of a Git checkout (found {toplevel}).",
            file=sys.stderr,
        )
        return 1

    try:
        status = _run_git_capture(["status", "--porcelain", "--untracked-files=no"], repo_root)
    except FileNotFoundError:
        print("Error: 'git' was not found in PATH. Install Git to use update.", file=sys.stderr)
        return 1

    if status.returncode != 0:
        detail = status.stderr.strip()
        suffix = f": {detail}" if detail else ""
        print(f"Error: could not check Git working tree status{suffix}.", file=sys.stderr)
        return 1

    dirty_lines = [line for line in status.stdout.splitlines() if line.strip()]
    if dirty_lines:
        print("Error: tracked files have uncommitted local modifications; refusing to update:", file=sys.stderr)
        for line in dirty_lines:
            print(f"  {line}", file=sys.stderr)
        print("Commit, stash (`git stash`), or discard your local changes and retry.", file=sys.stderr)
        return 1

    before = _head_sha(repo_root)

    print("Pulling latest changes (git pull --ff-only)...", flush=True)
    pull_rc = _invoke_runner(runner, ["git", "pull", "--ff-only"], repo_root)
    if pull_rc != 0:
        print(
            f"Error: 'git pull --ff-only' failed (exit code {pull_rc}). "
            "Check your branch's upstream tracking, network access, or reconcile diverged local commits manually.",
            file=sys.stderr,
        )
        return pull_rc

    after = _head_sha(repo_root)
    if not force and before and after and before == after:
        print(f"Already up to date ({after[:7]}); skipping rebuild.", flush=True)
        return 0

    cli_script = _resolve_cli_script(repo_root)
    print("Rebuilding and restarting Switch Lab...", flush=True)
    return _invoke_runner(runner, [sys.executable, str(cli_script), "rebuild"], repo_root)


def prompt_line(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default != "" else ""
    raw = input(f"{prompt}{suffix}: ").strip()
    return raw if raw else default


def prompt_yes_no(prompt: str, *, default: bool) -> bool:
    hint = "Y/n" if default else "y/N"
    raw = input(f"{prompt} [{hint}]: ").strip().lower()
    if not raw:
        return default
    return raw in ("y", "yes")


def do_setup_single(
    *,
    repo_root: Path,
    bind: str,
    http_port: int,
    restart: str,
    dry_run: bool,
    up: bool,
    runner: Runner,
) -> int:
    bind = validate_ipv4(bind, "bind address")
    http_port = validate_port(http_port, "HTTP port")
    restart = validate_restart(restart)

    env_path = repo_root / ENV_FILENAME
    override_path = repo_root / OVERRIDE_FILENAME
    existing_env = parse_env_file(env_path)
    uid_updates, uid_removals = _setup_uid_env_changes(existing_env)
    updates = {
        "COMPOSE_PATH_SEPARATOR": ":",
        "COMPOSE_FILE": DEFAULT_COMPOSE_FILE,
        "SWITCHLAB_BIND_ADDRESS": bind,
        "SWITCHLAB_HTTP_PORT": str(http_port),
        "SWITCHLAB_RESTART": restart,
        **uid_updates,
    }
    rendered_env = update_env_file(
        env_path,
        updates,
        remove_keys=("SWITCHLAB_SNMP_PORT", "SWITCHLAB_COA_PORT", *uid_removals),
        dry_run=dry_run,
    )
    ensure_host_storage(repo_root, {**existing_env, **updates}, dry_run=dry_run)
    if not dry_run and override_path.exists():
        override_path.unlink()

    if dry_run:
        print("[dry-run] .env:")
        print(rendered_env, end="")
        if override_path.exists():
            print(f"[dry-run] Would remove {OVERRIDE_FILENAME}")
        return 0

    print(f"Configured Single switch -> http://{bind}:{http_port} (restart={restart})")
    if up:
        return run_compose(repo_root, ["up", "--build", "-d"], runner)
    return 0


def do_setup_host(
    *,
    repo_root: Path,
    bind: str,
    http_port: int,
    restart: str,
    iface: str | None,
    ips: Sequence[str],
    apply_host: bool,
    dry_run: bool,
    up: bool,
    runner: Runner,
) -> int:
    bind = validate_ipv4(bind, "bind address")
    http_port = validate_port(http_port, "HTTP port")
    restart = validate_restart(restart)
    if ips and not iface:
        raise ValueError("--iface is required when --ips is specified.")

    env_path = repo_root / ENV_FILENAME
    override_path = repo_root / OVERRIDE_FILENAME
    existing_env = parse_env_file(env_path)
    uid_updates, uid_removals = _setup_uid_env_changes(existing_env)
    updates = {
        "COMPOSE_PATH_SEPARATOR": ":",
        "COMPOSE_FILE": HOST_COMPOSE_FILE,
        "SWITCHLAB_BIND_ADDRESS": bind,
        "SWITCHLAB_HTTP_PORT": str(http_port),
        "SWITCHLAB_RESTART": restart,
        **uid_updates,
    }
    rendered_env = update_env_file(
        env_path,
        updates,
        remove_keys=("SWITCHLAB_SNMP_PORT", "SWITCHLAB_COA_PORT", *uid_removals),
        dry_run=dry_run,
    )
    ensure_host_storage(repo_root, {**existing_env, **updates}, dry_run=dry_run)
    if not dry_run and override_path.exists():
        override_path.unlink()

    guide = format_host_network_guide(bind=bind, http_port=http_port, iface=iface, ips=ips)

    if dry_run:
        print("[dry-run] .env:")
        print(rendered_env, end="")
        if override_path.exists():
            print(f"[dry-run] Would remove {OVERRIDE_FILENAME}")
        print(guide)
        if apply_host:
            print("[dry-run] Would apply host sysctl/IPs via sudo.")
        return 0

    print(f"Configured Multi-switch (host) -> {HOST_COMPOSE_FILE}")
    print(guide)

    if apply_host:
        rc = apply_host_network(iface=iface, ips=ips, repo_root=repo_root, runner=runner)
        if rc != 0:
            return rc

    if up:
        return run_compose(repo_root, ["up", "--build", "-d"], runner)
    return 0


def do_setup_bridge(
    *,
    repo_root: Path,
    bind: str,
    http_port: int,
    restart: str,
    ips: Sequence[str] | None,
    count: int | None,
    base_snmp_port: int,
    base_coa_port: int,
    dry_run: bool,
    up: bool,
    runner: Runner,
) -> int:
    bind = validate_ipv4(bind, "bind address")
    http_port = validate_port(http_port, "HTTP port")
    restart = validate_restart(restart)
    base_snmp_port = validate_port(base_snmp_port, "base SNMP port")
    base_coa_port = validate_port(base_coa_port, "base CoA port")

    if ips and count is not None:
        raise ValueError("Specify either --ips or --count, not both.")
    if not ips and count is None:
        raise ValueError("Specify either --ips or --count.")

    mappings = build_bridge_mappings(
        bind=bind,
        ips=ips,
        count=count,
        base_snmp_port=base_snmp_port,
        base_coa_port=base_coa_port,
    )
    override_yaml = render_bridge_override_yaml(mappings, use_bind_env=not bool(ips))

    env_path = repo_root / ENV_FILENAME
    override_path = repo_root / OVERRIDE_FILENAME
    existing_env = parse_env_file(env_path)
    uid_updates, uid_removals = _setup_uid_env_changes(existing_env)
    updates = {
        "COMPOSE_PATH_SEPARATOR": ":",
        "COMPOSE_FILE": BRIDGE_COMPOSE_FILE,
        "SWITCHLAB_BIND_ADDRESS": bind,
        "SWITCHLAB_HTTP_PORT": str(http_port),
        "SWITCHLAB_SNMP_PORT": "161" if ips else str(base_snmp_port),
        "SWITCHLAB_COA_PORT": "3799" if ips else str(base_coa_port),
        "SWITCHLAB_RESTART": restart,
        **uid_updates,
    }
    rendered_env = update_env_file(env_path, updates, remove_keys=uid_removals, dry_run=dry_run)
    ensure_host_storage(repo_root, {**existing_env, **updates}, dry_run=dry_run)
    if not dry_run:
        override_path.write_text(override_yaml, encoding="utf-8")

    cheat_sheet = format_bridge_cheat_sheet(mappings, bind, http_port)

    if dry_run:
        print("[dry-run] .env:")
        print(rendered_env, end="")
        print(f"[dry-run] {OVERRIDE_FILENAME}:")
        print(override_yaml, end="")
        print(cheat_sheet)
        return 0

    print(f"Configured Multi-switch (bridge) -> {BRIDGE_COMPOSE_FILE}")
    print(cheat_sheet)
    if up:
        return run_compose(repo_root, ["up", "--build", "-d"], runner)
    return 0


def do_reset(*, repo_root: Path, dry_run: bool = False) -> int:
    env_path = repo_root / ENV_FILENAME
    override_path = repo_root / OVERRIDE_FILENAME
    changed = False

    if env_path.exists():
        rendered = update_env_file(
            env_path,
            {"COMPOSE_PATH_SEPARATOR": ":", "COMPOSE_FILE": DEFAULT_COMPOSE_FILE},
            remove_keys=("SWITCHLAB_SNMP_PORT", "SWITCHLAB_COA_PORT"),
            dry_run=dry_run,
        )
        changed = True
        if dry_run:
            print("[dry-run] .env:")
            print(rendered, end="")

    if override_path.exists():
        changed = True
        if dry_run:
            print(f"[dry-run] Would remove {OVERRIDE_FILENAME}")
        else:
            override_path.unlink()

    if not dry_run:
        if changed:
            print("Reset to default single-switch profile (compose.yaml).")
        else:
            print("Already using default single-switch profile.")
    return 0


def resolve_db_path(repo_root: Path, db_override: str | None = None) -> Path:
    if db_override:
        return _resolve_host_dir(repo_root, db_override)
    env_values = parse_env_file(repo_root / ENV_FILENAME)
    data_raw = env_values.get("SWITCHLAB_DATA_DIR") or os.environ.get("SWITCHLAB_DATA_DIR") or DEFAULT_DATA_DIR
    return _resolve_host_dir(repo_root, data_raw) / "switch.db"


def do_reset_password(*, repo_root: Path, db_path: Path | None = None, dry_run: bool = False) -> int:
    target = db_path if db_path is not None else resolve_db_path(repo_root)
    if not target.is_file():
        print(f"Error: Switch Lab database not found at {target}.", file=sys.stderr)
        return 1
    if dry_run:
        print(f"[dry-run] Would clear kv['admin_hash'] in {target} (keeping all switch configuration).")
        return 0
    try:
        conn = sqlite3.connect(str(target), timeout=5.0)
        try:
            has_kv = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'kv'"
            ).fetchone()
            if not has_kv:
                print(f"Error: {target} does not contain a Switch Lab kv table.", file=sys.stderr)
                return 1
            with conn:
                removed = conn.execute("DELETE FROM kv WHERE key = ?", ("admin_hash",)).rowcount
        finally:
            conn.close()
    except (sqlite3.Error, OSError) as exc:
        print(
            f"Error: could not update {target}: {exc} (check file permissions or stop Switch Lab and retry).",
            file=sys.stderr,
        )
        return 1
    if removed:
        print(f"Cleared administrator password in {target} (switch configuration preserved).")
        print("Open the Switch Lab UI to set a new administrator password.")
    else:
        print(f"No administrator password was set in {target} (first-run setup is already active).")
    return 0


def interactive_common_prompts(repo_root: Path) -> tuple[str, int, str]:
    existing = parse_env_file(repo_root / ENV_FILENAME)
    default_bind = existing.get("SWITCHLAB_BIND_ADDRESS") or detect_local_ipv4()
    default_port = existing.get("SWITCHLAB_HTTP_PORT") or "8000"
    default_restart = existing.get("SWITCHLAB_RESTART") or "no"

    bind = validate_ipv4(prompt_line("UI bind address", default_bind), "bind address")
    http_port = validate_port(prompt_line("HTTP port", default_port), "HTTP port")
    restart = validate_restart(prompt_line("Restart policy (no / unless-stopped)", default_restart))
    return bind, http_port, restart


def interactive_setup_host(repo_root: Path, runner: Runner) -> int:
    bind, http_port, restart = interactive_common_prompts(repo_root)
    iface = prompt_line("Secondary NIC (optional, e.g. ens192)", "")
    ips: list[str] = []
    if iface:
        raw_ips = prompt_line("Switch IPs with prefix (comma-separated, e.g. 192.0.2.11/24,192.0.2.12/24)", "")
        if raw_ips:
            ips = parse_host_ips(raw_ips)
    apply_host = prompt_yes_no("Apply host sysctl/IPs now via sudo?", default=False)
    rc = do_setup_host(
        repo_root=repo_root,
        bind=bind,
        http_port=http_port,
        restart=restart,
        iface=iface or None,
        ips=ips,
        apply_host=apply_host,
        dry_run=False,
        up=False,
        runner=runner,
    )
    if rc != 0:
        return rc
    if prompt_yes_no("Start now?", default=True):
        return run_compose(repo_root, ["up", "--build", "-d"], runner)
    return 0


def interactive_setup_bridge(repo_root: Path, runner: Runner) -> int:
    bind, http_port, restart = interactive_common_prompts(repo_root)
    spec = prompt_line("Switch IPs (comma-separated) or switch count", "3")
    ips: list[str] | None = None
    count: int | None = None
    if spec.isdigit():
        count = int(spec)
    else:
        ips = parse_bridge_ips(spec)
    rc = do_setup_bridge(
        repo_root=repo_root,
        bind=bind,
        http_port=http_port,
        restart=restart,
        ips=ips,
        count=count,
        base_snmp_port=1161,
        base_coa_port=13799,
        dry_run=False,
        up=False,
        runner=runner,
    )
    if rc != 0:
        return rc
    if prompt_yes_no("Start now?", default=True):
        return run_compose(repo_root, ["up", "--build", "-d"], runner)
    return 0


def interactive_setup(repo_root: Path, runner: Runner) -> int:
    print("Mode:")
    print("  1) Single switch")
    print("  2) Multi-switch host network (Linux)")
    print("  3) Multi-switch bridge")
    choice = prompt_line("Choice", "1")
    if choice == "1":
        bind, http_port, restart = interactive_common_prompts(repo_root)
        rc = do_setup_single(
            repo_root=repo_root,
            bind=bind,
            http_port=http_port,
            restart=restart,
            dry_run=False,
            up=False,
            runner=runner,
        )
        if rc != 0:
            return rc
        if prompt_yes_no("Start now?", default=True):
            return run_compose(repo_root, ["up", "--build", "-d"], runner)
        return 0
    if choice == "2":
        return interactive_setup_host(repo_root, runner)
    if choice == "3":
        return interactive_setup_bridge(repo_root, runner)
    raise ValueError(f"Unknown mode choice: {choice!r}")


def interactive_menu(repo_root: Path, runner: Runner) -> int:
    env_path = repo_root / ENV_FILENAME
    if not env_path.exists():
        print("Switch Lab (not configured)")
        print("  1) Setup")
        print("  2) Start (defaults: 127.0.0.1:8000)")
        print("  3) Update (git pull + rebuild if updated)")
        print("  0) Quit")
        choice = prompt_line("Choice", "1")
        if choice == "1":
            return interactive_setup(repo_root, runner)
        if choice == "2":
            return run_compose(repo_root, ["up", "--build", "-d"], runner)
        if choice == "3":
            return do_update(repo_root=repo_root, runner=runner)
        if choice in ("0", "q", "quit"):
            return 0
        raise ValueError(f"Unknown choice: {choice!r}")

    env_values = parse_env_file(env_path)
    mode = detect_mode(env_values)
    bind = env_values.get("SWITCHLAB_BIND_ADDRESS", "127.0.0.1")
    http_port = env_values.get("SWITCHLAB_HTTP_PORT", "8000")
    print(f"Switch Lab — {mode} (http://{bind}:{http_port})")
    print("  1) Start")
    print("  2) Rebuild")
    print("  3) Update (git pull + rebuild if updated)")
    print("  4) Stop")
    print("  5) Logs")
    print("  6) Status")
    print("  7) Setup / change mode")
    print("  8) Reset")
    print("  9) Reset admin password")
    print("  0) Quit")
    choice = prompt_line("Choice", "1")
    if choice == "1":
        return run_compose(repo_root, ["up", "-d"], runner)
    if choice == "2":
        return run_compose(repo_root, ["up", "--build", "-d"], runner)
    if choice == "3":
        return do_update(repo_root=repo_root, runner=runner)
    if choice == "4":
        return run_compose(repo_root, ["stop"], runner)
    if choice == "5":
        return run_compose(repo_root, ["logs", "-f"], runner)
    if choice == "6":
        return run_compose(repo_root, ["ps"], runner)
    if choice == "7":
        return interactive_setup(repo_root, runner)
    if choice == "8":
        return do_reset(repo_root=repo_root)
    if choice == "9":
        if not prompt_yes_no("Reset administrator password? (Switch configuration is kept)", default=False):
            return 0
        return do_reset_password(repo_root=repo_root)
    if choice in ("0", "q", "quit"):
        return 0
    raise ValueError(f"Unknown choice: {choice!r}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="switchlab",
        description="Switch Lab Docker launcher (run with no arguments for interactive menu).",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("setup", help="Guided interactive setup")

    p_up = sub.add_parser("up", help="Start Switch Lab (docker compose up -d)")
    p_up.add_argument("--build", action="store_true", help="Rebuild image before starting")

    sub.add_parser("rebuild", help="Rebuild and start (docker compose up --build -d)")
    p_update = sub.add_parser("update", help="Pull latest changes and rebuild if updated (git pull --ff-only)")
    p_update.add_argument("--force", action="store_true", help="Rebuild even if already up to date")
    sub.add_parser("down", help="Stop and remove containers (docker compose down)")
    sub.add_parser("stop", help="Stop containers (docker compose stop)")
    sub.add_parser("restart", help="Restart containers (docker compose restart)")
    sub.add_parser("status", help="Show container status (docker compose ps)")

    p_logs = sub.add_parser("logs", help="Show container logs (docker compose logs)")
    p_logs.add_argument("-f", "--follow", action="store_true", help="Follow log output")
    p_logs.add_argument("--tail", type=str, default=None, help="Number of lines to show from the end")

    p_host = sub.add_parser("setup-host", help="Configure Linux host-network multi-switch mode")
    p_host.add_argument("--bind", default=None, help="UI bind IPv4 address")
    p_host.add_argument("--http-port", type=int, default=8000, help="UI HTTP port (default: 8000)")
    p_host.add_argument(
        "--restart",
        choices=VALID_RESTART_POLICIES,
        default="no",
        help="Restart policy (default: no)",
    )
    p_host.add_argument("--iface", default=None, help="Secondary NIC name (e.g. ens192)")
    p_host.add_argument("--ips", default=None, help="Comma-separated IPv4/prefix list (e.g. 192.0.2.11/24,192.0.2.12/24)")
    p_host.add_argument("--apply-host", action="store_true", help="Apply host sysctl and IPs via sudo (Linux only)")
    p_host.add_argument("--dry-run", action="store_true", help="Preview changes without writing files")
    p_host.add_argument("--up", action="store_true", help="Run docker compose up --build -d after setup")

    p_bridge = sub.add_parser("setup-bridge", help="Configure Docker bridge multi-switch mode")
    p_bridge.add_argument("--bind", default="127.0.0.1", help="UI/default bind IPv4 address (default: 127.0.0.1)")
    p_bridge.add_argument("--http-port", type=int, default=8000, help="UI HTTP port (default: 8000)")
    p_bridge.add_argument(
        "--restart",
        choices=VALID_RESTART_POLICIES,
        default="no",
        help="Restart policy (default: no)",
    )
    p_bridge.add_argument("--ips", default=None, help="Comma-separated switch IPv4 addresses")
    p_bridge.add_argument("--count", type=int, default=None, help="Number of switches on distinct ports")
    p_bridge.add_argument("--base-snmp-port", type=int, default=1161, help="Base SNMP UDP port (default: 1161)")
    p_bridge.add_argument("--base-coa-port", type=int, default=13799, help="Base CoA UDP port (default: 13799)")
    p_bridge.add_argument("--dry-run", action="store_true", help="Preview changes without writing files")
    p_bridge.add_argument("--up", action="store_true", help="Run docker compose up --build -d after setup")

    p_reset = sub.add_parser("reset", help="Reset .env to default single-switch compose.yaml")
    p_reset.add_argument("--dry-run", action="store_true", help="Preview reset without modifying files")

    p_reset_pw = sub.add_parser(
        "reset-password",
        help="Clear administrator password hash in switch.db without wiping switch configuration",
    )
    p_reset_pw.add_argument("--db", default=None, help="Path to switch.db (default: SWITCHLAB_DATA_DIR/switch.db)")
    p_reset_pw.add_argument("--dry-run", action="store_true", help="Preview password reset without modifying switch.db")

    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    repo_root: Path = REPO_ROOT,
    runner: Runner = default_runner,
    is_tty: bool | None = None,
) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    tty = sys.stdin.isatty() if is_tty is None else is_tty
    parser = build_parser()

    if not raw_args:
        if tty:
            try:
                return interactive_menu(repo_root, runner)
            except (EOFError, KeyboardInterrupt):
                print()
                return 0
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
        parser.print_help()
        return 0

    args = parser.parse_args(raw_args)

    try:
        if args.command == "setup":
            return interactive_setup(repo_root, runner)
        if args.command == "up":
            cmd = ["up", "--build", "-d"] if args.build else ["up", "-d"]
            return run_compose(repo_root, cmd, runner)
        if args.command == "rebuild":
            return run_compose(repo_root, ["up", "--build", "-d"], runner)
        if args.command == "update":
            return do_update(repo_root=repo_root, runner=runner, force=args.force)
        if args.command == "down":
            return run_compose(repo_root, ["down"], runner)
        if args.command == "stop":
            return run_compose(repo_root, ["stop"], runner)
        if args.command == "restart":
            return run_compose(repo_root, ["restart"], runner)
        if args.command == "status":
            return run_compose(repo_root, ["ps"], runner)
        if args.command == "logs":
            cmd = ["logs"]
            if args.follow:
                cmd.append("-f")
            if args.tail is not None:
                cmd.extend(["--tail", args.tail])
            return run_compose(repo_root, cmd, runner)
        if args.command == "setup-host":
            if len(raw_args) == 1 and tty:
                return interactive_setup_host(repo_root, runner)
            bind = args.bind or detect_local_ipv4()
            ips = parse_host_ips(args.ips) if args.ips else []
            return do_setup_host(
                repo_root=repo_root,
                bind=bind,
                http_port=args.http_port,
                restart=args.restart,
                iface=args.iface,
                ips=ips,
                apply_host=args.apply_host,
                dry_run=args.dry_run,
                up=args.up,
                runner=runner,
            )
        if args.command == "setup-bridge":
            if len(raw_args) == 1 and tty:
                return interactive_setup_bridge(repo_root, runner)
            ips = parse_bridge_ips(args.ips) if args.ips else None
            return do_setup_bridge(
                repo_root=repo_root,
                bind=args.bind,
                http_port=args.http_port,
                restart=args.restart,
                ips=ips,
                count=args.count,
                base_snmp_port=args.base_snmp_port,
                base_coa_port=args.base_coa_port,
                dry_run=args.dry_run,
                up=args.up,
                runner=runner,
            )
        if args.command == "reset":
            return do_reset(repo_root=repo_root, dry_run=args.dry_run)
        if args.command == "reset-password":
            db_path = resolve_db_path(repo_root, args.db)
            return do_reset_password(repo_root=repo_root, db_path=db_path, dry_run=args.dry_run)
    except (EOFError, KeyboardInterrupt):
        print()
        return 0
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
