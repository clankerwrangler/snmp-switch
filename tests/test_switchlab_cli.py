from __future__ import annotations

import json
import os
import pty
import re
import select
import shutil
import stat
import subprocess
import sys
import termios
from pathlib import Path
from typing import Sequence

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SH_PATH = REPO_ROOT / "switchlab.sh"
PS_PATH = REPO_ROOT / "switchlab.ps1"

if not SH_PATH.exists():
    pytest.skip("switchlab.sh not present in test image", allow_module_level=True)


# Standard POSIX/Bash utilities allowed in the zero-Python PATH sandbox.
_SAFE_BIN_NAMES = (
    "bash",
    "sh",
    "cat",
    "chmod",
    "chown",
    "dirname",
    "basename",
    "env",
    "id",
    "mkdir",
    "mv",
    "rm",
    "uname",
    "git",
    "ip",
    "hostname",
    "tr",
    "sed",
    "grep",
    "printf",
    "mktemp",
    "touch",
    "head",
    "tail",
    "wc",
)


def _parse_env_file(path: Path) -> dict[str, str]:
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


def _parse_override_ports(yaml_text: str) -> list[dict[str, str]]:
    """Minimal strict parser for the generated compose.multi.override.yaml ports block."""
    ports: list[dict[str, str]] = []
    in_ports = False
    current: dict[str, str] | None = None
    for raw in yaml_text.splitlines():
        if raw.startswith("#") or not raw.strip():
            continue
        if raw == "    ports:":
            in_ports = True
            continue
        if in_ports:
            if not raw.startswith("      "):
                in_ports = False
                continue
            m_item = re.match(r"^\s{6}-\s+(\w+):\s*(.+)$", raw)
            if m_item:
                if current is not None:
                    ports.append(current)
                current = {m_item.group(1): m_item.group(2).strip().strip('"')}
                continue
            m_field = re.match(r"^\s{8}(\w+):\s*(.+)$", raw)
            if m_field and current is not None:
                current[m_field.group(1)] = m_field.group(2).strip().strip('"')
                continue
            raise AssertionError(f"Unexpected line in ports section: {raw!r}")
    if current is not None:
        ports.append(current)
    return ports


class LauncherSandbox:
    """Isolated repo checkout + zero-Python PATH with stubbed docker/system tools."""

    def __init__(
        self,
        root: Path,
        *,
        include_git: bool = True,
        docker_script: str | None = None,
        extra_stubs: dict[str, str] | None = None,
    ) -> None:
        self.root = root
        self.repo = root / "repo"
        self.bin_dir = root / "bin"
        self.log_file = root / "calls.log"
        self.repo.mkdir(parents=True, exist_ok=True)
        self.bin_dir.mkdir(parents=True, exist_ok=True)

        self.script = self.repo / "switchlab.sh"
        shutil.copy2(SH_PATH, self.script)
        self.script.chmod(0o755)

        for name in _SAFE_BIN_NAMES:
            if name == "git" and not include_git:
                continue
            target = shutil.which(name)
            if target:
                link = self.bin_dir / name
                if not link.exists():
                    link.symlink_to(target)

        # Default fake docker stub (pure sh, logs argv + cwd + UID/GID env).
        if docker_script is None:
            docker_script = (
                "#!/bin/sh\n"
                f'LOG="{self.log_file}"\n'
                'printf "CMD\\t%s\\tUID=%s\\tGID=%s" "$(pwd -P)" "${SWITCHLAB_UID-}" "${SWITCHLAB_GID-}" >> "$LOG"\n'
                'for a in "$@"; do printf "\\t%s" "$a" >> "$LOG"; done\n'
                'printf "\\n" >> "$LOG"\n'
                "exit 0\n"
            )
        self.install_stub("docker", docker_script)

        if extra_stubs:
            for name, content in extra_stubs.items():
                self.install_stub(name, content)

        # Prove zero Python / sqlite3 / jq / perl on restricted PATH.
        restricted = str(self.bin_dir)
        for forbidden in ("python", "python3", "sqlite3", "jq", "perl"):
            assert shutil.which(forbidden, path=restricted) is None, f"{forbidden} leaked into restricted PATH"

    def install_stub(self, name: str, content: str) -> Path:
        path = self.bin_dir / name
        if path.is_symlink() or path.exists():
            path.unlink()
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)
        return path

    def env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        base = {
            "PATH": str(self.bin_dir),
            "HOME": str(self.root),
            "LC_ALL": "C",
        }
        if extra:
            base.update(extra)
        return base

    def clear_log(self) -> None:
        if self.log_file.exists():
            self.log_file.unlink()

    def read_calls(self) -> list[tuple[list[str], Path, dict[str, str]]]:
        if not self.log_file.exists():
            return []
        records: list[tuple[list[str], Path, dict[str, str]]] = []
        for line in self.log_file.read_text(encoding="utf-8").splitlines():
            parts = line.split("\t")
            assert parts[0] == "CMD", f"Unexpected log record: {line!r}"
            cwd = Path(parts[1])
            env_info: dict[str, str] = {}
            for kv in parts[2:4]:
                k, v = kv.split("=", 1)
                if v != "":
                    env_info[k] = v
            argv = parts[4:]
            records.append((argv, cwd, env_info))
        return records

    def run(
        self,
        args: Sequence[str],
        *,
        stdin_text: str | None = None,
        extra_env: dict[str, str] | None = None,
        cwd: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(self.script), *args],
            cwd=str(cwd or self.repo),
            env=self.env(extra_env),
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def run_pty(
        self,
        args: Sequence[str],
        answers: Sequence[str],
        *,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        master_fd, slave_fd = pty.openpty()
        try:
            attrs = termios.tcgetattr(slave_fd)
            attrs[3] = attrs[3] & ~termios.ECHO
            termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)

            proc = subprocess.Popen(
                [str(self.script), *args],
                cwd=str(self.repo),
                env=self.env(extra_env),
                stdin=slave_fd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                close_fds=True,
            )
            os.close(slave_fd)
            slave_fd = -1

            payload = "".join(f"{ans}\n" for ans in answers).encode("utf-8")
            if payload:
                os.write(master_fd, payload)

            # Drain stdout/stderr cleanly until process exits.
            out_bytes, err_bytes = proc.communicate(timeout=20)
            return subprocess.CompletedProcess(
                [str(self.script), *args],
                proc.returncode,
                out_bytes.decode("utf-8", errors="replace"),
                err_bytes.decode("utf-8", errors="replace"),
            )
        finally:
            if slave_fd >= 0:
                os.close(slave_fd)
            # Drain any unread master bytes before closing.
            while True:
                r, _, _ = select.select([master_fd], [], [], 0)
                if not r:
                    break
                try:
                    if not os.read(master_fd, 4096):
                        break
                except OSError:
                    break
            os.close(master_fd)


def _install_fake_route_ip(sb: LauncherSandbox, ip_addr: str) -> None:
    sb.install_stub(
        "ip",
        f"#!/bin/sh\necho '192.0.2.1 via 192.0.2.254 dev eth0 src {ip_addr} uid 1000'\n",
    )


def test_launcher_scripts_syntax_and_zero_host_python() -> None:
    assert SH_PATH.exists()
    assert PS_PATH.exists()
    assert os.access(SH_PATH, os.X_OK)
    assert not (REPO_ROOT / "scripts" / "switchlab_cli.py").exists()

    check = subprocess.run(["bash", "-n", str(SH_PATH)], capture_output=True, text=True, check=False)
    assert check.returncode == 0, check.stderr

    sh_text = SH_PATH.read_text(encoding="utf-8")
    assert "switchlab_cli.py" not in sh_text
    assert "python3" not in sh_text

    # switchlab.ps1 must stay pure 7-bit ASCII so Windows PowerShell 5.1 parses it without needing a BOM.
    ps_bytes = PS_PATH.read_bytes()
    assert all(b < 128 for b in ps_bytes), "switchlab.ps1 contains non-ASCII bytes unsafe for PowerShell 5.1"
    ps_text = ps_bytes.decode("ascii")
    assert "switchlab_cli.py" not in ps_text
    assert "python3" not in ps_text


def test_non_interactive_zero_args_and_help(tmp_path: Path) -> None:
    sb = LauncherSandbox(tmp_path)

    res = sb.run([])
    assert res.returncode == 0
    assert "usage: switchlab" in res.stdout
    assert "setup-single" in res.stdout
    assert "update" in res.stdout
    assert "reset-password" in res.stdout
    assert sb.read_calls() == []

    for flag in ("-h", "--help", "help"):
        h = sb.run([flag])
        assert h.returncode == 0
        assert "usage: switchlab" in h.stdout

    for sub in ("setup", "setup-single", "setup-host", "setup-bridge", "up", "rebuild", "update", "logs", "reset", "reset-password"):
        sh_res = sb.run([sub, "--help"])
        assert sh_res.returncode == 0
        assert f"usage: switchlab {sub}" in sh_res.stdout

    bad = sb.run(["bogus-command"])
    assert bad.returncode == 2
    assert "Unknown command" in bad.stderr


def test_short_subcommands_dispatch(tmp_path: Path) -> None:
    sb = LauncherSandbox(tmp_path)
    cases = [
        (["up"], ["compose", "up", "-d"]),
        (["up", "--build"], ["compose", "up", "--build", "-d"]),
        (["rebuild"], ["compose", "up", "--build", "-d"]),
        (["down"], ["compose", "down"]),
        (["stop"], ["compose", "stop"]),
        (["restart"], ["compose", "restart"]),
        (["status"], ["compose", "ps"]),
        (["logs"], ["compose", "logs"]),
        (["logs", "-f", "--tail", "50"], ["compose", "logs", "-f", "--tail", "50"]),
        (["logs", "--follow", "--tail=25"], ["compose", "logs", "-f", "--tail", "25"]),
    ]
    for argv, expected in cases:
        sb.clear_log()
        res = sb.run(argv)
        assert res.returncode == 0, res.stderr
        calls = sb.read_calls()
        assert len(calls) == 1
        assert calls[0][0] == expected
        assert calls[0][1] == sb.repo.resolve()


def test_setup_single_writes_env_preserves_comments_and_removes_override(tmp_path: Path) -> None:
    sb = LauncherSandbox(tmp_path)
    env_path = sb.repo / ".env"
    env_path.write_text(
        "# Keep this comment\n"
        "SWITCHLAB_SECURE_COOKIES=1\n"
        "SWITCHLAB_SNMP_PORT=1161\n"
        "SWITCHLAB_COA_PORT=13799\n",
        encoding="utf-8",
    )
    override_path = sb.repo / "compose.multi.override.yaml"
    override_path.write_text("services: {}\n", encoding="utf-8")

    dry = sb.run(["setup-single", "--bind", "192.0.2.20", "--http-port", "8081", "--restart", "unless-stopped", "--dry-run", "--up"])
    assert dry.returncode == 0, dry.stderr
    assert "[dry-run] .env:" in dry.stdout
    assert "[dry-run] Would remove compose.multi.override.yaml" in dry.stdout
    assert override_path.exists()
    assert sb.read_calls() == []

    res = sb.run(["setup-single", "--bind", "192.0.2.20", "--http-port", "8081", "--restart", "unless-stopped", "--up"])
    assert res.returncode == 0, res.stderr
    assert not override_path.exists()
    env_text = env_path.read_text(encoding="utf-8")
    assert "# Keep this comment" in env_text
    assert "SWITCHLAB_SECURE_COOKIES=1" in env_text
    parsed = _parse_env_file(env_path)
    assert parsed["COMPOSE_FILE"] == "compose.yaml"
    assert parsed["SWITCHLAB_BIND_ADDRESS"] == "192.0.2.20"
    assert parsed["SWITCHLAB_HTTP_PORT"] == "8081"
    assert parsed["SWITCHLAB_RESTART"] == "unless-stopped"
    assert "SWITCHLAB_SNMP_PORT" not in parsed
    assert "SWITCHLAB_COA_PORT" not in parsed
    assert [c[0] for c in sb.read_calls()] == [["compose", "up", "--build", "-d"]]


def test_setup_host_writes_env_preserves_unrelated_keys_and_prints_guide(tmp_path: Path) -> None:
    sb = LauncherSandbox(tmp_path)
    env_path = sb.repo / ".env"
    env_path.write_text(
        "# Custom comment\n"
        "SWITCHLAB_SECURE_COOKIES=1\n"
        "CUSTOM_FLAG=keepme\n"
        "SWITCHLAB_BIND_ADDRESS=127.0.0.1\n",
        encoding="utf-8",
    )
    override_path = sb.repo / "compose.multi.override.yaml"
    override_path.write_text("services: {}\n", encoding="utf-8")

    res = sb.run(
        [
            "setup-host",
            "--bind",
            "192.0.2.10",
            "--http-port",
            "8080",
            "--restart",
            "unless-stopped",
            "--iface",
            "ens192",
            "--ips",
            "192.0.2.11/24,192.0.2.12/24",
        ]
    )
    assert res.returncode == 0, res.stderr
    assert sb.read_calls() == []  # Never mutates host networking without --apply-host
    assert not override_path.exists()

    env_text = env_path.read_text(encoding="utf-8")
    assert "# Custom comment" in env_text
    assert "SWITCHLAB_SECURE_COOKIES=1" in env_text
    assert "CUSTOM_FLAG=keepme" in env_text
    parsed = _parse_env_file(env_path)
    assert parsed["COMPOSE_PATH_SEPARATOR"] == ":"
    assert parsed["COMPOSE_FILE"] == "compose.host.yaml"
    assert parsed["SWITCHLAB_BIND_ADDRESS"] == "192.0.2.10"
    assert parsed["SWITCHLAB_HTTP_PORT"] == "8080"
    assert parsed["SWITCHLAB_RESTART"] == "unless-stopped"

    assert "net.ipv4.ip_unprivileged_port_start=161" in res.stdout
    assert "sudo ip addr add 192.0.2.11/24 dev ens192" in res.stdout
    assert "/etc/network/interfaces.d/switchlab-ips" in res.stdout
    assert "address 192.0.2.12/24" in res.stdout

    # Idempotent re-run must not duplicate keys
    res2 = sb.run(["setup-host", "--bind", "192.0.2.10", "--http-port", "8080", "--restart", "unless-stopped"])
    assert res2.returncode == 0, res2.stderr
    lines = [ln for ln in env_path.read_text(encoding="utf-8").splitlines() if ln.startswith("COMPOSE_FILE=")]
    assert lines == ["COMPOSE_FILE=compose.host.yaml"]

    # Validation checks
    assert sb.run(["setup-host", "--bind", "192.0.2.10", "--ips", "192.0.2.11/24"]).returncode == 2
    assert sb.run(["setup-host", "--bind", "192.0.2.10", "--iface", "ens192", "--ips", "192.0.2.11"]).returncode == 2
    assert sb.run(["setup-host", "--bind", "01.2.3.4"]).returncode == 2
    assert sb.run(["setup-host", "--bind", "192.0.2.10", "--restart", "always"]).returncode == 2


def test_setup_host_apply_host_and_up(tmp_path: Path) -> None:
    sudo_log = tmp_path / "sudo.log"
    sb = LauncherSandbox(
        tmp_path,
        extra_stubs={
            "uname": "#!/bin/sh\necho Linux\n",
            "sudo": (
                "#!/bin/sh\n"
                f'printf "sudo" >> "{sudo_log}"\n'
                f'for a in "$@"; do printf "\\t%s" "$a" >> "{sudo_log}"; done\n'
                f'printf "\\n" >> "{sudo_log}"\n'
                "exit 0\n"
            ),
        },
    )
    res = sb.run(
        [
            "setup-host",
            "--bind",
            "192.0.2.10",
            "--iface",
            "ens192",
            "--ips",
            "192.0.2.11/24,192.0.2.12/24",
            "--apply-host",
            "--up",
        ]
    )
    assert res.returncode == 0, res.stderr
    sudo_lines = [ln.split("\t") for ln in sudo_log.read_text(encoding="utf-8").splitlines()]
    assert sudo_lines == [
        ["sudo", "sysctl", "-w", "net.ipv4.ip_unprivileged_port_start=161"],
        ["sudo", "ip", "addr", "replace", "192.0.2.11/24", "dev", "ens192"],
        ["sudo", "ip", "addr", "replace", "192.0.2.12/24", "dev", "ens192"],
    ]
    assert [c[0] for c in sb.read_calls()] == [["compose", "up", "--build", "-d"]]

    # Non-Linux refuses --apply-host
    sb.install_stub("uname", "#!/bin/sh\necho Darwin\n")
    res_mac = sb.run(["setup-host", "--bind", "192.0.2.10", "--apply-host"])
    assert res_mac.returncode == 1
    assert "--apply-host is only supported on Linux" in res_mac.stderr


def test_setup_host_dry_run_writes_nothing(tmp_path: Path) -> None:
    sb = LauncherSandbox(tmp_path)
    res = sb.run(
        [
            "setup-host",
            "--bind",
            "192.0.2.10",
            "--iface",
            "ens192",
            "--ips",
            "192.0.2.11/24",
            "--apply-host",
            "--dry-run",
            "--up",
        ]
    )
    assert res.returncode == 0, res.stderr
    assert not (sb.repo / ".env").exists()
    assert sb.read_calls() == []
    assert "[dry-run] .env:" in res.stdout


def test_setup_bridge_count_generates_override_and_env(tmp_path: Path) -> None:
    sb = LauncherSandbox(tmp_path)
    res = sb.run(
        [
            "setup-bridge",
            "--bind",
            "127.0.0.1",
            "--count",
            "3",
            "--base-snmp-port",
            "1161",
            "--base-coa-port",
            "13799",
        ]
    )
    assert res.returncode == 0, res.stderr
    parsed = _parse_env_file(sb.repo / ".env")
    assert parsed["COMPOSE_PATH_SEPARATOR"] == ":"
    assert parsed["COMPOSE_FILE"] == "compose.yaml:compose.multi.override.yaml"
    assert parsed["SWITCHLAB_BIND_ADDRESS"] == "127.0.0.1"
    assert parsed["SWITCHLAB_SNMP_PORT"] == "1161"
    assert parsed["SWITCHLAB_COA_PORT"] == "13799"

    override_text = (sb.repo / "compose.multi.override.yaml").read_text(encoding="utf-8")
    assert 'SWITCHLAB_SNMP_LISTEN_PORT: ""' in override_text
    assert 'SWITCHLAB_COA_LISTEN_PORT: ""' in override_text

    ports = _parse_override_ports(override_text)
    assert len(ports) == 4
    assert ports[0] == {
        "target": "1162",
        "published": "1162",
        "host_ip": "${SWITCHLAB_BIND_ADDRESS:-127.0.0.1}",
        "protocol": "udp",
    }
    assert ports[3] == {
        "target": "13801",
        "published": "13801",
        "host_ip": "${SWITCHLAB_BIND_ADDRESS:-127.0.0.1}",
        "protocol": "udp",
    }

    assert "Listen IP" in res.stdout
    assert "0.0.0.0" in res.stdout
    assert "127.0.0.1:1161" in res.stdout
    assert "127.0.0.1:1163" in res.stdout


def test_setup_bridge_ips_avoids_duplicate_bind_port_conflict(tmp_path: Path) -> None:
    sb = LauncherSandbox(tmp_path)
    res = sb.run(
        [
            "setup-bridge",
            "--bind",
            "192.0.2.10",
            "--ips",
            "192.0.2.10,192.0.2.11,192.0.2.12",
        ]
    )
    assert res.returncode == 0, res.stderr
    override_text = (sb.repo / "compose.multi.override.yaml").read_text(encoding="utf-8")
    ports = _parse_override_ports(override_text)

    assert len(ports) == 4
    assert all(p["host_ip"] != "192.0.2.10" for p in ports)
    assert ports[0] == {"target": "1161", "published": "161", "host_ip": "192.0.2.11", "protocol": "udp"}
    assert ports[1] == {"target": "13799", "published": "3799", "host_ip": "192.0.2.11", "protocol": "udp"}
    assert ports[2] == {"target": "1162", "published": "161", "host_ip": "192.0.2.12", "protocol": "udp"}
    assert ports[3] == {"target": "13800", "published": "3799", "host_ip": "192.0.2.12", "protocol": "udp"}

    assert "Listen IP" in res.stdout
    assert "0.0.0.0" in res.stdout
    assert "192.0.2.10:161" in res.stdout
    assert "192.0.2.11:161" in res.stdout
    assert "192.0.2.12:161" in res.stdout


def test_setup_bridge_dry_run_and_validation(tmp_path: Path) -> None:
    sb = LauncherSandbox(tmp_path)
    res_dry = sb.run(["setup-bridge", "--count", "2", "--dry-run"])
    assert res_dry.returncode == 0, res_dry.stderr
    assert not (sb.repo / ".env").exists()
    assert not (sb.repo / "compose.multi.override.yaml").exists()

    assert sb.run(["setup-bridge"]).returncode == 2
    assert sb.run(["setup-bridge", "--count", "2", "--ips", "192.0.2.11"]).returncode == 2
    assert sb.run(["setup-bridge", "--count", "2", "--base-snmp-port", "160"]).returncode == 2
    assert sb.run(["setup-bridge", "--count", "0"]).returncode == 2
    assert sb.run(["setup-bridge", "--ips", "999.0.0.1"]).returncode == 2

    # Transitioning from --count to --ips resets SWITCHLAB_SNMP_PORT/COA_PORT to 161/3799
    assert sb.run(["setup-bridge", "--count", "2"]).returncode == 0
    assert _parse_env_file(sb.repo / ".env")["SWITCHLAB_SNMP_PORT"] == "1161"
    assert sb.run(["setup-bridge", "--bind", "192.0.2.10", "--ips", "192.0.2.10,192.0.2.11"]).returncode == 0
    parsed_ips = _parse_env_file(sb.repo / ".env")
    assert parsed_ips["SWITCHLAB_SNMP_PORT"] == "161"
    assert parsed_ips["SWITCHLAB_COA_PORT"] == "3799"


def test_reset_restores_default_compose_and_removes_override(tmp_path: Path) -> None:
    sb = LauncherSandbox(tmp_path)
    (sb.repo / ".env").write_text("# Keep comment\nEXTRA_SETTING=hello\n", encoding="utf-8")
    assert sb.run(["setup-bridge", "--count", "2"]).returncode == 0

    assert (sb.repo / "compose.multi.override.yaml").exists()
    before_reset = _parse_env_file(sb.repo / ".env")
    assert before_reset["SWITCHLAB_SNMP_PORT"] == "1161"
    assert before_reset["SWITCHLAB_COA_PORT"] == "13799"

    assert sb.run(["reset", "--dry-run"]).returncode == 0
    assert (sb.repo / "compose.multi.override.yaml").exists()

    assert sb.run(["reset"]).returncode == 0
    assert not (sb.repo / "compose.multi.override.yaml").exists()
    env_text = (sb.repo / ".env").read_text(encoding="utf-8")
    assert "# Keep comment" in env_text
    parsed = _parse_env_file(sb.repo / ".env")
    assert parsed["COMPOSE_FILE"] == "compose.yaml"
    assert parsed["EXTRA_SETTING"] == "hello"
    assert "SWITCHLAB_SNMP_PORT" not in parsed
    assert "SWITCHLAB_COA_PORT" not in parsed


def test_bridge_count_to_interactive_single_setup_clears_stale_ports(tmp_path: Path) -> None:
    sb = LauncherSandbox(tmp_path)
    (sb.repo / ".env").write_text("# User note\nSWITCHLAB_SECURE_COOKIES=1\n", encoding="utf-8")
    assert sb.run(["setup-bridge", "--count", "3"]).returncode == 0
    assert (sb.repo / "compose.multi.override.yaml").exists()
    assert _parse_env_file(sb.repo / ".env")["SWITCHLAB_SNMP_PORT"] == "1161"
    assert _parse_env_file(sb.repo / ".env")["SWITCHLAB_COA_PORT"] == "13799"

    res = sb.run(["setup"], stdin_text="1\n\n\n\nn\n")
    assert res.returncode == 0, res.stderr
    assert not (sb.repo / "compose.multi.override.yaml").exists()
    env_text = (sb.repo / ".env").read_text(encoding="utf-8")
    assert "# User note" in env_text
    parsed = _parse_env_file(sb.repo / ".env")
    assert parsed["COMPOSE_FILE"] == "compose.yaml"
    assert parsed["SWITCHLAB_SECURE_COOKIES"] == "1"
    assert "SWITCHLAB_SNMP_PORT" not in parsed
    assert "SWITCHLAB_COA_PORT" not in parsed


def test_interactive_setup_command_bridge_count_default(tmp_path: Path) -> None:
    sb = LauncherSandbox(tmp_path)
    _install_fake_route_ip(sb, "127.0.0.1")
    sb.install_stub("hostname", "#!/bin/sh\necho 127.0.0.1\n")

    res = sb.run(["setup"], stdin_text="3\n\n\n\n\nn\n")
    assert res.returncode == 0, res.stderr
    assert sb.read_calls() == []
    override_text = (sb.repo / "compose.multi.override.yaml").read_text(encoding="utf-8")
    ports = _parse_override_ports(override_text)
    assert len(ports) == 4
    parsed = _parse_env_file(sb.repo / ".env")
    assert parsed["SWITCHLAB_SNMP_PORT"] == "1161"
    assert parsed["SWITCHLAB_COA_PORT"] == "13799"


def test_interactive_zero_arg_menus_and_tty_fallthrough_via_pty(tmp_path: Path) -> None:
    # Unconfigured zero-arg first run defaults to Setup -> Single switch -> Start now
    sb1 = LauncherSandbox(tmp_path / "first")
    _install_fake_route_ip(sb1, "192.0.2.10")
    res = sb1.run_pty([], ["", "", "", "", "", ""])
    assert res.returncode == 0, res.stderr
    assert "Switch Lab (not configured)" in res.stdout
    assert "  1) Setup\n" in res.stdout
    assert "  2) Start\n" in res.stdout
    assert "  3) Update\n" in res.stdout
    assert "(git pull" not in res.stdout
    parsed = _parse_env_file(sb1.repo / ".env")
    assert parsed["COMPOSE_FILE"] == "compose.yaml"
    assert parsed["SWITCHLAB_BIND_ADDRESS"] == "192.0.2.10"
    assert parsed["SWITCHLAB_HTTP_PORT"] == "8000"
    assert parsed["SWITCHLAB_RESTART"] == "no"
    assert [c[0] for c in sb1.read_calls()] == [["compose", "up", "--build", "-d"]]

    # Configured menu actions
    sb2 = LauncherSandbox(tmp_path / "configured")
    (sb2.repo / ".env").write_text(
        "COMPOSE_PATH_SEPARATOR=:\n"
        "COMPOSE_FILE=compose.host.yaml\n"
        "SWITCHLAB_BIND_ADDRESS=192.0.2.10\n"
        "SWITCHLAB_HTTP_PORT=8000\n",
        encoding="utf-8",
    )
    menu_checks = [
        ("1", ["compose", "up", "-d"]),
        ("2", ["compose", "up", "--build", "-d"]),
        ("4", ["compose", "stop"]),
        ("5", ["compose", "logs", "-f"]),
        ("6", ["compose", "ps"]),
    ]
    for choice, expected_cmd in menu_checks:
        sb2.clear_log()
        m = sb2.run_pty([], [choice])
        assert m.returncode == 0, m.stderr
        assert [c[0] for c in sb2.read_calls()] == [expected_cmd]
        assert "Multi-switch (host)" in m.stdout
        assert "  2) Rebuild\n" in m.stdout
        assert "  3) Update\n" in m.stdout
        assert "  7) Setup\n" in m.stdout
        assert "  8) Reset config\n" in m.stdout
        assert "  9) Reset password\n" in m.stdout
        assert "(git pull" not in m.stdout

    # Quit option
    sb2.clear_log()
    q = sb2.run_pty([], ["0"])
    assert q.returncode == 0
    assert sb2.read_calls() == []

    # Zero-flag setup-host & setup-bridge TTY fallthrough
    sb3 = LauncherSandbox(tmp_path / "fallthrough")
    _install_fake_route_ip(sb3, "192.0.2.10")
    h = sb3.run_pty(
        ["setup-host"],
        ["192.0.2.10", "8000", "unless-stopped", "ens192", "192.0.2.11/24,192.0.2.12/24", "n", "n"],
    )
    assert h.returncode == 0, h.stderr
    assert sb3.read_calls() == []
    assert _parse_env_file(sb3.repo / ".env")["COMPOSE_FILE"] == "compose.host.yaml"

    b = sb3.run_pty(["setup-bridge"], ["127.0.0.1", "8000", "no", "192.0.2.11,192.0.2.12", "y"])
    assert b.returncode == 0, b.stderr
    assert _parse_env_file(sb3.repo / ".env")["COMPOSE_FILE"] == "compose.yaml:compose.multi.override.yaml"
    assert (sb3.repo / "compose.multi.override.yaml").exists()
    assert [c[0] for c in sb3.read_calls()] == [["compose", "up", "--build", "-d"]]


def test_host_storage_dirs_and_uid_gid_injection_non_root_posix(tmp_path: Path) -> None:
    fake_id = '#!/bin/sh\ncase "$1" in -u) echo 1042;; -g) echo 1043;; *) echo 1042;; esac\n'
    sb = LauncherSandbox(tmp_path / "main", extra_stubs={"id": fake_id})

    # Zero-setup `up` creates ./data & ./secrets (0700) and injects host UID:GID into compose env.
    assert sb.run(["up"]).returncode == 0
    assert (sb.repo / "data").is_dir()
    assert (sb.repo / "secrets").is_dir()
    assert stat.S_IMODE((sb.repo / "secrets").stat().st_mode) == 0o700
    calls = sb.read_calls()
    assert len(calls) == 1
    assert calls[0][0] == ["compose", "up", "-d"]
    assert calls[0][2] == {"UID": "1042", "GID": "1043"}

    # `rebuild` prepares custom bind-mount dirs and preserves explicit UID/GID in .env.
    custom_data = tmp_path / "state-dir"
    custom_key = tmp_path / "key-dir"
    (sb.repo / ".env").write_text(
        f"SWITCHLAB_DATA_DIR={custom_data}\n"
        f"SWITCHLAB_KEY_DIR={custom_key}\n"
        "SWITCHLAB_UID=2001\n"
        "SWITCHLAB_GID=2002\n",
        encoding="utf-8",
    )
    sb.clear_log()
    assert sb.run(["rebuild"]).returncode == 0
    assert custom_data.is_dir()
    assert custom_key.is_dir()
    assert stat.S_IMODE(custom_key.stat().st_mode) == 0o700
    calls2 = sb.read_calls()
    assert calls2[0][0] == ["compose", "up", "--build", "-d"]
    assert calls2[0][2] == {}

    # `setup-host --dry-run` creates nothing; real `setup-host` records UID/GID in .env
    sb_dry = LauncherSandbox(tmp_path / "dry", extra_stubs={"id": fake_id})
    assert sb_dry.run(["setup-host", "--bind", "192.0.2.10", "--dry-run"]).returncode == 0
    assert not (sb_dry.repo / "data").exists()
    assert not (sb_dry.repo / "secrets").exists()

    sb_setup = LauncherSandbox(tmp_path / "setup", extra_stubs={"id": fake_id})
    assert sb_setup.run(["setup-host", "--bind", "192.0.2.10"]).returncode == 0
    assert (sb_setup.repo / "data").is_dir()
    assert (sb_setup.repo / "secrets").is_dir()
    assert stat.S_IMODE((sb_setup.repo / "secrets").stat().st_mode) == 0o700
    parsed = _parse_env_file(sb_setup.repo / ".env")
    assert parsed["SWITCHLAB_UID"] == "1042"
    assert parsed["SWITCHLAB_GID"] == "1043"


def test_host_storage_root_keeps_non_root_10001_and_chowns(tmp_path: Path) -> None:
    chown_log = tmp_path / "chown.log"
    sb = LauncherSandbox(
        tmp_path,
        extra_stubs={
            "id": "#!/bin/sh\necho 0\n",
            "chown": (
                "#!/bin/sh\n"
                f'printf "chown" >> "{chown_log}"\n'
                f'for a in "$@"; do printf "\\t%s" "$a" >> "{chown_log}"; done\n'
                f'printf "\\n" >> "{chown_log}"\n'
                "exit 0\n"
            ),
        },
    )
    (sb.repo / ".env").write_text("SWITCHLAB_UID=0\nSWITCHLAB_GID=0\n", encoding="utf-8")
    res = sb.run(["setup-bridge", "--count", "2", "--up"])
    assert res.returncode == 0, res.stderr

    parsed = _parse_env_file(sb.repo / ".env")
    assert "SWITCHLAB_UID" not in parsed
    assert "SWITCHLAB_GID" not in parsed
    assert (sb.repo / "data").is_dir()
    assert (sb.repo / "secrets").is_dir()
    assert stat.S_IMODE((sb.repo / "secrets").stat().st_mode) == 0o700

    chown_lines = [ln.split("\t") for ln in chown_log.read_text(encoding="utf-8").splitlines()]
    assert any(
        "10001:10001" in row and str(sb.repo / "data") in row and str(sb.repo / "secrets") in row
        for row in chown_lines
    ), chown_lines
    calls = sb.read_calls()
    assert calls[0][0] == ["compose", "up", "--build", "-d"]
    assert calls[0][2] == {"UID": "10001", "GID": "10001"}


def test_compose_files_use_host_bind_mounts_and_non_root_defaults() -> None:
    for filename in ("compose.yaml", "compose.host.yaml"):
        path = REPO_ROOT / filename
        assert path.exists(), f"Missing {filename}"
        text = path.read_text(encoding="utf-8")
        assert 'user: "${SWITCHLAB_UID:-10001}:${SWITCHLAB_GID:-10001}"' in text, filename
        assert "HOME: /tmp" in text, filename
        assert '"${SWITCHLAB_DATA_DIR:-./data}:/data"' in text, filename
        assert '"${SWITCHLAB_KEY_DIR:-./secrets}:/key"' in text, filename
        assert "switchlab-data" not in text, filename
        assert "switchlab-key" not in text, filename
        assert not re.search(r"^volumes:\s*$", text, flags=re.MULTILINE), f"Unexpected top-level volumes in {filename}"
        assert "cap_drop: [ALL]" in text, filename
        assert "no-new-privileges:true" in text, filename
        assert "read_only: true" in text, filename

    gitignore = REPO_ROOT / ".gitignore"
    if gitignore.exists():
        lines = {ln.strip() for ln in gitignore.read_text(encoding="utf-8").splitlines()}
        assert "data/" in lines and "secrets/" in lines
    dockerignore = REPO_ROOT / ".dockerignore"
    if dockerignore.exists():
        lines = {ln.strip() for ln in dockerignore.read_text(encoding="utf-8").splitlines()}
        assert "data" in lines and "secrets" in lines


def test_compose_host_healthcheck_probes_configured_bind_and_port(monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib.request

    text = (REPO_ROOT / "compose.host.yaml").read_text(encoding="utf-8")
    assert 'SWITCHLAB_BIND_ADDRESS: "${SWITCHLAB_BIND_ADDRESS:-127.0.0.1}"' in text
    assert 'SWITCHLAB_HTTP_PORT: "${SWITCHLAB_HTTP_PORT:-8000}"' in text
    assert "healthcheck:" in text

    match = re.search(r'^\s*-\s+"(import os, urllib\.request; .+)"\s*$', text, flags=re.MULTILINE)
    assert match, "Expected Python healthcheck probe in compose.host.yaml"
    probe_code = match.group(1)

    seen_urls: list[tuple[str, float | None]] = []

    def fake_urlopen(url: str, timeout: float | None = None) -> None:
        seen_urls.append((url, timeout))

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    cases = [
        ("192.0.2.10", "8000", "http://192.0.2.10:8000/healthz"),
        ("192.0.2.10", "8088", "http://192.0.2.10:8088/healthz"),
        ("0.0.0.0", "8000", "http://127.0.0.1:8000/healthz"),
        ("", "", "http://127.0.0.1:8000/healthz"),
        ("::", "8000", "http://[::1]:8000/healthz"),
        ("2001:db8::10", "9000", "http://[2001:db8::10]:9000/healthz"),
        ("[2001:db8::10]", "9000", "http://[2001:db8::10]:9000/healthz"),
    ]
    for bind, port, expected_url in cases:
        seen_urls.clear()
        monkeypatch.setenv("SWITCHLAB_BIND_ADDRESS", bind)
        monkeypatch.setenv("SWITCHLAB_HTTP_PORT", port)
        exec(compile(probe_code, "compose.host.yaml:healthcheck", "exec"), {})
        assert seen_urls == [(expected_url, 2)]


def test_reset_password_via_container_preserves_switch_config(tmp_path: Path) -> None:
    from cryptography.fernet import Fernet
    from switchlab.engine import Engine
    from switchlab.models import initial_configuration
    from switchlab.storage import Store

    # Fake docker runtime simulating the Switch Lab container (maps /data and -v HOST:/reset-db
    # and runs the piped python snippet using the test interpreter inside the simulated container).
    state_file = tmp_path / "docker_state.json"
    calls_file = tmp_path / "docker_calls.jsonl"
    container_shim = tmp_path / "fake_docker_runtime.py"
    container_shim.write_text(
        "import json, os, pathlib, subprocess, sys\n"
        "state = json.loads(pathlib.Path(sys.argv[1]).read_text())\n"
        "calls_path = pathlib.Path(sys.argv[2])\n"
        "args = sys.argv[3:]\n"
        "with calls_path.open('a', encoding='utf-8') as f:\n"
        "    f.write(json.dumps(args) + '\\n')\n"
        "if args[:5] == ['compose', 'ps', '--status', 'running', '-q']:\n"
        "    if state.get('running'):\n"
        "        print('deadbeef1234')\n"
        "    raise SystemExit(0)\n"
        "mounts = {'/data': state['data_dir']}\n"
        "i = 0\n"
        "while i < len(args):\n"
        "    if args[i] == '-v' and i + 1 < len(args):\n"
        "        host_dir, cont_dir = args[i + 1].split(':', 1)\n"
        "        mounts[cont_dir] = host_dir\n"
        "        i += 2\n"
        "        continue\n"
        "    i += 1\n"
        "dash_idx = args.index('-')\n"
        "cont_db = args[dash_idx + 1]\n"
        "display_db = args[dash_idx + 2]\n"
        "host_db = cont_db\n"
        "for c_dir, h_dir in mounts.items():\n"
        "    if cont_db.startswith(c_dir + '/'):\n"
        "        host_db = os.path.join(h_dir, cont_db[len(c_dir) + 1:])\n"
        "        break\n"
        "snippet = sys.stdin.read()\n"
        "proc = subprocess.run([sys.executable, '-', host_db, display_db], input=snippet, text=True)\n"
        "raise SystemExit(proc.returncode)\n",
        encoding="utf-8",
    )

    docker_wrapper = (
        "#!/bin/sh\n"
        f'exec "{sys.executable}" "{container_shim}" "{state_file}" "{calls_file}" "$@"\n'
    )
    sb = LauncherSandbox(tmp_path / "sb", docker_script=docker_wrapper)

    data_dir = tmp_path / "custom-data"
    db_path = data_dir / "switch.db"
    key = Fernet.generate_key()

    store = Store(str(db_path), key)
    try:
        assert store.create_administrator("argon2-hash-placeholder") is True
        cfg = initial_configuration(4)
        cfg.switch.name = "Preserved Core Switch"
        eng = Engine(cfg, store)
        store.commit(eng.state, eng.idempotency, durable=True, save_startup=True)
        eid, boots = store.engine_boot()
        assert store.administrator_hash() == "argon2-hash-placeholder"
    finally:
        store.close()

    (sb.repo / ".env").write_text(
        f"COMPOSE_FILE=compose.host.yaml\nSWITCHLAB_DATA_DIR={data_dir}\n",
        encoding="utf-8",
    )
    state_file.write_text(json.dumps({"running": True, "data_dir": str(data_dir)}), encoding="utf-8")

    # --dry-run touches neither DB nor Docker
    dry = sb.run(["reset-password", "--dry-run"])
    assert dry.returncode == 0
    assert "[dry-run] Would clear kv['admin_hash']" in dry.stdout
    assert not calls_file.exists()
    check_store = Store(str(db_path), key)
    try:
        assert check_store.administrator_hash() == "argon2-hash-placeholder"
    finally:
        check_store.close()

    # Interactive menu option 9 declined keeps admin_hash intact
    dec = sb.run_pty([], ["9", "n"])
    assert dec.returncode == 0
    assert not calls_file.exists()

    # Running container uses `docker compose exec -T`
    res = sb.run(["reset-password"])
    assert res.returncode == 0, res.stderr
    assert "Cleared administrator password" in res.stdout
    logged = [json.loads(ln) for ln in calls_file.read_text(encoding="utf-8").splitlines()]
    assert logged[0] == ["compose", "ps", "--status", "running", "-q", "switchlab"]
    assert logged[1][:6] == ["compose", "exec", "-T", "switchlab", "python", "-"]
    assert logged[1][6] == "/data/switch.db"

    reopened = Store(str(db_path), key)
    try:
        assert reopened.administrator_hash() is None
        loaded = reopened.load()
        assert loaded is not None and loaded.switch.name == "Preserved Core Switch"
        assert reopened.get("engine_identity") == eid.hex()
        assert reopened.get("engine_boots") == boots
        assert reopened.create_administrator("argon2-hash-second") is True
    finally:
        reopened.close()

    # Stopped container uses `docker compose run --rm -T --no-deps --entrypoint python` via interactive option 9
    calls_file.unlink()
    state_file.write_text(json.dumps({"running": False, "data_dir": str(data_dir)}), encoding="utf-8")
    conf = sb.run_pty([], ["9", "y"])
    assert conf.returncode == 0, conf.stderr
    assert "Cleared administrator password" in conf.stdout
    logged2 = [json.loads(ln) for ln in calls_file.read_text(encoding="utf-8").splitlines()]
    assert logged2[1][:8] == ["compose", "run", "--rm", "-T", "--no-deps", "--entrypoint", "python", "switchlab"]

    # Second run is idempotent when admin_hash is already cleared
    idem = sb.run(["reset-password"])
    assert idem.returncode == 0
    assert "No administrator password was set" in idem.stdout

    # Custom --db path outside SWITCHLAB_DATA_DIR bind-mounts its parent directory at /reset-db
    alt_dir = tmp_path / "alt-backup"
    alt_db = alt_dir / "backup.db"
    alt_store = Store(str(alt_db), key)
    try:
        assert alt_store.create_administrator("argon2-alt") is True
    finally:
        alt_store.close()
    calls_file.unlink()
    alt_res = sb.run(["reset-password", "--db", str(alt_db)])
    assert alt_res.returncode == 0, alt_res.stderr
    assert "Cleared administrator password" in alt_res.stdout
    logged_alt = [json.loads(ln) for ln in calls_file.read_text(encoding="utf-8").splitlines()]
    assert "-v" in logged_alt[0]
    v_idx = logged_alt[0].index("-v")
    assert logged_alt[0][v_idx + 1] == f"{alt_dir.resolve()}:/reset-db"
    assert "/reset-db/backup.db" in logged_alt[0]

    # Missing database returns non-zero without invoking Docker
    missing = sb.run(["reset-password", "--db", str(tmp_path / "missing.db")])
    assert missing.returncode == 1
    assert "database not found" in missing.stderr


def test_update_fails_when_git_missing_or_not_a_repo(tmp_path: Path) -> None:
    # git missing from PATH
    sb_nogit = LauncherSandbox(tmp_path / "nogit", include_git=False)
    res = sb_nogit.run(["update"])
    assert res.returncode == 1
    assert "'git' was not found in PATH" in res.stderr
    assert sb_nogit.read_calls() == []

    if shutil.which("git") is None:
        return

    # Plain directory (not a git repo)
    sb_plain = LauncherSandbox(tmp_path / "plain")
    res_plain = sb_plain.run(["update"])
    assert res_plain.returncode == 1
    assert "not a Git repository" in res_plain.stderr

    # Nested directory inside an unrelated parent git repo
    parent = tmp_path / "parent"
    parent.mkdir()
    subprocess.run(["git", "init"], cwd=str(parent), check=True, capture_output=True)
    sb_nested = LauncherSandbox(parent / "nested-holder")
    res_nested = sb_nested.run(["update"])
    assert res_nested.returncode == 1
    assert "not the root of a Git checkout" in res_nested.stderr


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_update_real_git_checkout_pulls_skips_noop_forces_and_execs_fresh_script(tmp_path: Path) -> None:
    def git(cwd: Path, *args: str) -> str:
        res = subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            check=True,
        )
        return res.stdout.strip()

    remote = tmp_path / "origin.git"
    upstream = tmp_path / "upstream"
    marker = tmp_path / "rebuild-marker.txt"

    git(tmp_path, "init", "--bare", str(remote))
    git(tmp_path, "clone", str(remote), str(upstream))
    git(upstream, "config", "user.name", "Switch Lab Test")
    git(upstream, "config", "user.email", "test@example.invalid")

    (upstream / "README.md").write_text("v1\n", encoding="utf-8")
    shutil.copy2(SH_PATH, upstream / "switchlab.sh")
    (upstream / "switchlab.sh").chmod(0o755)
    git(upstream, "add", ".")
    git(upstream, "commit", "-m", "v1")
    git(upstream, "push", "-u", "origin", "HEAD")

    sb = LauncherSandbox(tmp_path / "client")
    shutil.rmtree(sb.repo)
    git(tmp_path / "client", "clone", str(remote), str(sb.repo))
    git(sb.repo, "config", "user.name", "Switch Lab Test")
    git(sb.repo, "config", "user.email", "test@example.invalid")
    sb.script = sb.repo / "switchlab.sh"

    # Untracked runtime files (.env, override, data, secrets) must NOT block update
    (sb.repo / ".env").write_text("SWITCHLAB_HTTP_PORT=8080\n", encoding="utf-8")
    (sb.repo / "compose.multi.override.yaml").write_text("services: {}\n", encoding="utf-8")
    (sb.repo / "data").mkdir()
    (sb.repo / "data" / "switch.db").write_text("local-db", encoding="utf-8")
    (sb.repo / "secrets").mkdir()
    (sb.repo / "secrets" / "config.key").write_text("local-key", encoding="utf-8")

    # Push v2 upstream where the freshly pulled switchlab.sh records proof of `rebuild` execution
    (upstream / "README.md").write_text("v2\n", encoding="utf-8")
    real_v2 = SH_PATH.read_text(encoding="utf-8").replace(
        "            run_compose up --build -d\n            return $?\n            ;;\n        update)",
        f'            printf "rebuilt-by-v2" > "{marker}"\n            run_compose up --build -d\n            return $?\n            ;;\n        update)',
        1,
    )
    assert 'printf "rebuilt-by-v2"' in real_v2
    (upstream / "switchlab.sh").write_text(real_v2, encoding="utf-8")
    (upstream / "switchlab.sh").chmod(0o755)
    git(upstream, "commit", "-am", "v2")
    git(upstream, "push")

    # Pull v2 -> execs freshly pulled v2 switchlab.sh rebuild!
    res = sb.run(["update"])
    assert res.returncode == 0, res.stderr
    assert (sb.repo / "README.md").read_text(encoding="utf-8") == "v2\n"
    assert marker.read_text(encoding="utf-8") == "rebuilt-by-v2"
    assert [c[0] for c in sb.read_calls()] == [["compose", "up", "--build", "-d"]]
    assert (sb.repo / ".env").read_text(encoding="utf-8") == "SWITCHLAB_HTTP_PORT=8080\n"
    assert (sb.repo / "data" / "switch.db").read_text(encoding="utf-8") == "local-db"
    assert (sb.repo / "secrets" / "config.key").read_text(encoding="utf-8") == "local-key"

    # Re-running update when already up to date skips rebuild
    head_v2 = git(sb.repo, "rev-parse", "HEAD")
    marker.unlink()
    sb.clear_log()
    res_noop = sb.run(["update"])
    assert res_noop.returncode == 0, res_noop.stderr
    assert not marker.exists()
    assert sb.read_calls() == []
    assert f"Already up to date ({head_v2[:7]}); skipping rebuild." in res_noop.stdout

    # Interactive menu option 3 dispatches update (configured)
    res_menu = sb.run_pty([], ["3"])
    assert res_menu.returncode == 0, res_menu.stderr
    assert f"Already up to date ({head_v2[:7]}); skipping rebuild." in res_menu.stdout

    # --force rebuilds even when already up to date
    res_force = sb.run(["update", "--force"])
    assert res_force.returncode == 0, res_force.stderr
    assert marker.read_text(encoding="utf-8") == "rebuilt-by-v2"
    assert [c[0] for c in sb.read_calls()] == [["compose", "up", "--build", "-d"]]

    # Dirty tracked file must refuse before pulling v3
    (upstream / "README.md").write_text("v3\n", encoding="utf-8")
    git(upstream, "commit", "-am", "v3")
    git(upstream, "push")

    (sb.repo / "README.md").write_text("local-uncommitted-edit\n", encoding="utf-8")
    marker.unlink()
    sb.clear_log()
    res_dirty = sb.run(["update"])
    assert res_dirty.returncode == 1
    assert not marker.exists()
    assert sb.read_calls() == []
    assert (sb.repo / "README.md").read_text(encoding="utf-8") == "local-uncommitted-edit\n"
    assert "uncommitted local modifications" in res_dirty.stderr
    assert "README.md" in res_dirty.stderr

    # Diverged local commit fails non-fast-forward without invoking rebuild
    git(sb.repo, "checkout", "--", "README.md")
    (sb.repo / "README.md").write_text("local-commit\n", encoding="utf-8")
    git(sb.repo, "commit", "-am", "local diverge")
    res_div = sb.run(["update"])
    assert res_div.returncode != 0
    assert not marker.exists()
    assert sb.read_calls() == []
    assert "git pull --ff-only" in res_div.stderr

    # Local git repo with no upstream branch fails cleanly with guidance
    sb_noup = LauncherSandbox(tmp_path / "no-upstream")
    git(sb_noup.repo, "init")
    git(sb_noup.repo, "config", "user.name", "Switch Lab Test")
    git(sb_noup.repo, "config", "user.email", "test@example.invalid")
    (sb_noup.repo / "README.md").write_text("init\n", encoding="utf-8")
    git(sb_noup.repo, "add", ".")
    git(sb_noup.repo, "commit", "-m", "init")
    res_noup = sb_noup.run(["update"])
    assert res_noup.returncode != 0
    assert "git pull --ff-only" in res_noup.stderr
