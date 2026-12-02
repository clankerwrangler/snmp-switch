from __future__ import annotations

import importlib.util
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Sequence

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "switchlab_cli.py"

if not SCRIPT_PATH.exists():
    pytest.skip("scripts/switchlab_cli.py not present in test image", allow_module_level=True)

_SPEC = importlib.util.spec_from_file_location("switchlab_cli", SCRIPT_PATH)
assert _SPEC and _SPEC.loader
cli = importlib.util.module_from_spec(_SPEC)
sys.modules["switchlab_cli"] = cli
_SPEC.loader.exec_module(cli)


class Recorder:
    def __init__(self, rc: int = 0) -> None:
        self.calls: list[tuple[list[str], Path]] = []
        self.rc = rc

    def __call__(self, cmd: Sequence[str], cwd: Path) -> int:
        self.calls.append((list(cmd), cwd))
        return self.rc


def _feed_inputs(monkeypatch: pytest.MonkeyPatch, answers: Sequence[str]) -> None:
    it = iter(answers)
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(it))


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


def test_non_interactive_zero_args_prints_help(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rec = Recorder()
    rc = cli.main([], repo_root=tmp_path, runner=rec, is_tty=False)
    assert rc == 0
    out = capsys.readouterr().out
    assert "usage: switchlab" in out
    assert "setup" in out
    assert rec.calls == []


def test_short_subcommands_dispatch(tmp_path: Path) -> None:
    cases = [
        (["up"], ["docker", "compose", "up", "-d"]),
        (["up", "--build"], ["docker", "compose", "up", "--build", "-d"]),
        (["rebuild"], ["docker", "compose", "up", "--build", "-d"]),
        (["down"], ["docker", "compose", "down"]),
        (["stop"], ["docker", "compose", "stop"]),
        (["restart"], ["docker", "compose", "restart"]),
        (["status"], ["docker", "compose", "ps"]),
        (["logs"], ["docker", "compose", "logs"]),
        (["logs", "-f", "--tail", "50"], ["docker", "compose", "logs", "-f", "--tail", "50"]),
    ]
    for argv, expected in cases:
        rec = Recorder()
        rc = cli.main(argv, repo_root=tmp_path, runner=rec, is_tty=False)
        assert rc == 0
        assert rec.calls == [(expected, tmp_path)]


def test_setup_host_writes_env_preserves_unrelated_keys_and_prints_guide(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env_path = tmp_path / ".env"
    env_path.write_text(
        "# Custom comment\n"
        "SWITCHLAB_SECURE_COOKIES=1\n"
        "CUSTOM_FLAG=keepme\n"
        "SWITCHLAB_BIND_ADDRESS=127.0.0.1\n",
        encoding="utf-8",
    )
    override_path = tmp_path / "compose.multi.override.yaml"
    override_path.write_text("services: {}\n", encoding="utf-8")

    rec = Recorder()
    rc = cli.main(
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
        ],
        repo_root=tmp_path,
        runner=rec,
        is_tty=False,
    )
    assert rc == 0
    assert rec.calls == []  # Never mutates host networking without --apply-host
    assert not override_path.exists()

    env_text = env_path.read_text(encoding="utf-8")
    assert "# Custom comment" in env_text
    assert "SWITCHLAB_SECURE_COOKIES=1" in env_text
    assert "CUSTOM_FLAG=keepme" in env_text
    parsed = cli.parse_env_file(env_path)
    assert parsed["COMPOSE_PATH_SEPARATOR"] == ":"
    assert parsed["COMPOSE_FILE"] == "compose.host.yaml"
    assert parsed["SWITCHLAB_BIND_ADDRESS"] == "192.0.2.10"
    assert parsed["SWITCHLAB_HTTP_PORT"] == "8080"
    assert parsed["SWITCHLAB_RESTART"] == "unless-stopped"

    out = capsys.readouterr().out
    assert "net.ipv4.ip_unprivileged_port_start=161" in out
    assert "sudo ip addr add 192.0.2.11/24 dev ens192" in out
    assert "/etc/network/interfaces.d/switchlab-ips" in out
    assert "address 192.0.2.12/24" in out

    # Idempotent re-run must not duplicate keys
    rc2 = cli.main(
        ["setup-host", "--bind", "192.0.2.10", "--http-port", "8080", "--restart", "unless-stopped"],
        repo_root=tmp_path,
        runner=rec,
        is_tty=False,
    )
    assert rc2 == 0
    lines = [ln for ln in env_path.read_text(encoding="utf-8").splitlines() if ln.startswith("COMPOSE_FILE=")]
    assert lines == ["COMPOSE_FILE=compose.host.yaml"]


def test_setup_host_apply_host_and_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli.platform, "system", lambda: "Linux")
    rec = Recorder()
    rc = cli.main(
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
        ],
        repo_root=tmp_path,
        runner=rec,
        is_tty=False,
    )
    assert rc == 0
    assert [c[0] for c in rec.calls] == [
        ["sudo", "sysctl", "-w", "net.ipv4.ip_unprivileged_port_start=161"],
        ["sudo", "ip", "addr", "replace", "192.0.2.11/24", "dev", "ens192"],
        ["sudo", "ip", "addr", "replace", "192.0.2.12/24", "dev", "ens192"],
        ["docker", "compose", "up", "--build", "-d"],
    ]


def test_setup_host_dry_run_writes_nothing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rec = Recorder()
    rc = cli.main(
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
        ],
        repo_root=tmp_path,
        runner=rec,
        is_tty=False,
    )
    assert rc == 0
    assert not (tmp_path / ".env").exists()
    assert rec.calls == []
    assert "[dry-run] .env:" in capsys.readouterr().out


def test_setup_bridge_count_generates_override_and_env(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rec = Recorder()
    rc = cli.main(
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
        ],
        repo_root=tmp_path,
        runner=rec,
        is_tty=False,
    )
    assert rc == 0
    parsed = cli.parse_env_file(tmp_path / ".env")
    assert parsed["COMPOSE_PATH_SEPARATOR"] == ":"
    assert parsed["COMPOSE_FILE"] == "compose.yaml:compose.multi.override.yaml"
    assert parsed["SWITCHLAB_BIND_ADDRESS"] == "127.0.0.1"
    assert parsed["SWITCHLAB_SNMP_PORT"] == "1161"
    assert parsed["SWITCHLAB_COA_PORT"] == "13799"

    override_text = (tmp_path / "compose.multi.override.yaml").read_text(encoding="utf-8")
    assert 'SWITCHLAB_SNMP_LISTEN_PORT: ""' in override_text
    assert 'SWITCHLAB_COA_LISTEN_PORT: ""' in override_text

    # Switch 1 uses compose.yaml's SWITCHLAB_SNMP_PORT/SWITCHLAB_COA_PORT -> 161/3799,
    # so only Switch 2 (1162/13800) and Switch 3 (1163/13801) appear in the override.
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

    out = capsys.readouterr().out
    assert "Listen IP" in out
    assert "0.0.0.0" in out
    assert "127.0.0.1:1161" in out
    assert "127.0.0.1:1163" in out


def test_setup_bridge_ips_avoids_duplicate_bind_port_conflict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rec = Recorder()
    rc = cli.main(
        [
            "setup-bridge",
            "--bind",
            "192.0.2.10",
            "--ips",
            "192.0.2.10,192.0.2.11,192.0.2.12",
        ],
        repo_root=tmp_path,
        runner=rec,
        is_tty=False,
    )
    assert rc == 0
    override_text = (tmp_path / "compose.multi.override.yaml").read_text(encoding="utf-8")
    ports = _parse_override_ports(override_text)

    # 192.0.2.10 already maps 161/3799 via compose.yaml, so only 192.0.2.11 and 192.0.2.12 appear here
    assert len(ports) == 4
    assert all(p["host_ip"] != "192.0.2.10" for p in ports)
    assert ports[0] == {"target": "1161", "published": "161", "host_ip": "192.0.2.11", "protocol": "udp"}
    assert ports[1] == {"target": "13799", "published": "3799", "host_ip": "192.0.2.11", "protocol": "udp"}
    assert ports[2] == {"target": "1162", "published": "161", "host_ip": "192.0.2.12", "protocol": "udp"}
    assert ports[3] == {"target": "13800", "published": "3799", "host_ip": "192.0.2.12", "protocol": "udp"}

    out = capsys.readouterr().out
    assert "Listen IP" in out
    assert "0.0.0.0" in out
    assert "192.0.2.10:161" in out
    assert "192.0.2.11:161" in out
    assert "192.0.2.12:161" in out


def test_setup_bridge_dry_run_and_validation(tmp_path: Path) -> None:
    rec = Recorder()
    rc = cli.main(["setup-bridge", "--count", "2", "--dry-run"], repo_root=tmp_path, runner=rec, is_tty=False)
    assert rc == 0
    assert not (tmp_path / ".env").exists()
    assert not (tmp_path / "compose.multi.override.yaml").exists()

    rc_missing = cli.main(["setup-bridge"], repo_root=tmp_path, runner=rec, is_tty=False)
    assert rc_missing == 2

    rc_both = cli.main(
        ["setup-bridge", "--count", "2", "--ips", "192.0.2.11"],
        repo_root=tmp_path,
        runner=rec,
        is_tty=False,
    )
    assert rc_both == 2

    rc_collide = cli.main(
        ["setup-bridge", "--count", "2", "--base-snmp-port", "160"],
        repo_root=tmp_path,
        runner=rec,
        is_tty=False,
    )
    assert rc_collide == 2

    # Transitioning from --count (non-default ports) to --ips resets SWITCHLAB_SNMP_PORT/COA_PORT to 161/3799
    assert cli.main(["setup-bridge", "--count", "2"], repo_root=tmp_path, runner=rec, is_tty=False) == 0
    assert cli.parse_env_file(tmp_path / ".env")["SWITCHLAB_SNMP_PORT"] == "1161"
    assert (
        cli.main(
            ["setup-bridge", "--bind", "192.0.2.10", "--ips", "192.0.2.10,192.0.2.11"],
            repo_root=tmp_path,
            runner=rec,
            is_tty=False,
        )
        == 0
    )
    parsed_ips = cli.parse_env_file(tmp_path / ".env")
    assert parsed_ips["SWITCHLAB_SNMP_PORT"] == "161"
    assert parsed_ips["SWITCHLAB_COA_PORT"] == "3799"


def test_reset_restores_default_compose_and_removes_override(tmp_path: Path) -> None:
    rec = Recorder()
    (tmp_path / ".env").write_text("# Keep comment\nEXTRA_SETTING=hello\n", encoding="utf-8")
    cli.main(["setup-bridge", "--count", "2"], repo_root=tmp_path, runner=rec, is_tty=False)

    assert (tmp_path / "compose.multi.override.yaml").exists()
    before_reset = cli.parse_env_file(tmp_path / ".env")
    assert before_reset["SWITCHLAB_SNMP_PORT"] == "1161"
    assert before_reset["SWITCHLAB_COA_PORT"] == "13799"

    rc_dry = cli.main(["reset", "--dry-run"], repo_root=tmp_path, runner=rec, is_tty=False)
    assert rc_dry == 0
    assert (tmp_path / "compose.multi.override.yaml").exists()

    rc = cli.main(["reset"], repo_root=tmp_path, runner=rec, is_tty=False)
    assert rc == 0
    assert not (tmp_path / "compose.multi.override.yaml").exists()
    env_text = (tmp_path / ".env").read_text(encoding="utf-8")
    assert "# Keep comment" in env_text
    parsed = cli.parse_env_file(tmp_path / ".env")
    assert parsed["COMPOSE_FILE"] == "compose.yaml"
    assert parsed["EXTRA_SETTING"] == "hello"
    assert "SWITCHLAB_SNMP_PORT" not in parsed
    assert "SWITCHLAB_COA_PORT" not in parsed


def test_bridge_count_to_interactive_single_setup_clears_stale_ports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rec = Recorder()
    (tmp_path / ".env").write_text("# User note\nSWITCHLAB_SECURE_COOKIES=1\n", encoding="utf-8")
    assert cli.main(["setup-bridge", "--count", "3"], repo_root=tmp_path, runner=rec, is_tty=False) == 0
    assert (tmp_path / "compose.multi.override.yaml").exists()
    assert cli.parse_env_file(tmp_path / ".env")["SWITCHLAB_SNMP_PORT"] == "1161"
    assert cli.parse_env_file(tmp_path / ".env")["SWITCHLAB_COA_PORT"] == "13799"

    # Interactive `setup` -> Mode 1 (Single switch), accept existing bind/port/restart, don't start
    _feed_inputs(monkeypatch, ["1", "", "", "", "n"])
    assert cli.main(["setup"], repo_root=tmp_path, runner=rec, is_tty=True) == 0
    assert not (tmp_path / "compose.multi.override.yaml").exists()
    env_text = (tmp_path / ".env").read_text(encoding="utf-8")
    assert "# User note" in env_text
    parsed = cli.parse_env_file(tmp_path / ".env")
    assert parsed["COMPOSE_FILE"] == "compose.yaml"
    assert parsed["SWITCHLAB_SECURE_COOKIES"] == "1"
    assert "SWITCHLAB_SNMP_PORT" not in parsed
    assert "SWITCHLAB_COA_PORT" not in parsed


def test_interactive_zero_arg_first_run_defaults_to_setup_single(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli, "detect_local_ipv4", lambda: "192.0.2.10")
    # Menu choice "" -> 1 (Setup)
    # Mode "" -> 1 (Single switch)
    # Bind "" -> 192.0.2.10, Port "" -> 8000, Restart "" -> no
    # Start now "" -> Y
    _feed_inputs(monkeypatch, ["", "", "", "", "", ""])
    rec = Recorder()
    rc = cli.main([], repo_root=tmp_path, runner=rec, is_tty=True)
    assert rc == 0
    parsed = cli.parse_env_file(tmp_path / ".env")
    assert parsed["COMPOSE_FILE"] == "compose.yaml"
    assert parsed["SWITCHLAB_BIND_ADDRESS"] == "192.0.2.10"
    assert parsed["SWITCHLAB_HTTP_PORT"] == "8000"
    assert parsed["SWITCHLAB_RESTART"] == "no"
    assert rec.calls == [(["docker", "compose", "up", "--build", "-d"], tmp_path)]


def test_interactive_configured_menu_actions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".env").write_text(
        "COMPOSE_PATH_SEPARATOR=:\n"
        "COMPOSE_FILE=compose.host.yaml\n"
        "SWITCHLAB_BIND_ADDRESS=192.0.2.10\n"
        "SWITCHLAB_HTTP_PORT=8000\n",
        encoding="utf-8",
    )
    menu_checks = [
        ("1", ["docker", "compose", "up", "-d"]),
        ("2", ["docker", "compose", "up", "--build", "-d"]),
        ("4", ["docker", "compose", "stop"]),
        ("5", ["docker", "compose", "logs", "-f"]),
        ("6", ["docker", "compose", "ps"]),
    ]
    for choice, expected_cmd in menu_checks:
        _feed_inputs(monkeypatch, [choice])
        rec = Recorder()
        rc = cli.main([], repo_root=tmp_path, runner=rec, is_tty=True)
        assert rc == 0
        assert rec.calls == [(expected_cmd, tmp_path)]
        out = capsys.readouterr().out
        assert "Multi-switch (host)" in out
        assert "2) Rebuild" in out
        assert "3) Update (git pull + rebuild if updated)" in out


def test_interactive_setup_zero_flag_host_and_bridge_fallthrough(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli, "detect_local_ipv4", lambda: "192.0.2.10")

    # Zero-flag `setup-host` in a TTY falls through to interactive host prompts
    _feed_inputs(
        monkeypatch,
        [
            "192.0.2.10",
            "8000",
            "unless-stopped",
            "ens192",
            "192.0.2.11/24,192.0.2.12/24",
            "n",  # do not apply host sysctl/IPs
            "n",  # do not start now
        ],
    )
    rec = Recorder()
    rc = cli.main(["setup-host"], repo_root=tmp_path, runner=rec, is_tty=True)
    assert rc == 0
    assert rec.calls == []
    assert cli.parse_env_file(tmp_path / ".env")["COMPOSE_FILE"] == "compose.host.yaml"

    # Zero-flag `setup-bridge` in a TTY falls through to interactive bridge prompts
    _feed_inputs(
        monkeypatch,
        [
            "127.0.0.1",
            "8000",
            "no",
            "192.0.2.11,192.0.2.12",
            "y",  # start now
        ],
    )
    rec2 = Recorder()
    rc2 = cli.main(["setup-bridge"], repo_root=tmp_path, runner=rec2, is_tty=True)
    assert rc2 == 0
    assert cli.parse_env_file(tmp_path / ".env")["COMPOSE_FILE"] == "compose.yaml:compose.multi.override.yaml"
    assert (tmp_path / "compose.multi.override.yaml").exists()
    assert rec2.calls == [(["docker", "compose", "up", "--build", "-d"], tmp_path)]


def test_interactive_setup_command_bridge_count_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli, "detect_local_ipv4", lambda: "127.0.0.1")
    # Mode 3 (bridge), defaults for bind/port/restart, default "3" switches, don't start
    _feed_inputs(monkeypatch, ["3", "", "", "", "", "n"])
    rec = Recorder()
    rc = cli.main(["setup"], repo_root=tmp_path, runner=rec, is_tty=True)
    assert rc == 0
    assert rec.calls == []
    override_text = (tmp_path / "compose.multi.override.yaml").read_text(encoding="utf-8")
    ports = _parse_override_ports(override_text)
    assert len(ports) == 4
    parsed = cli.parse_env_file(tmp_path / ".env")
    assert parsed["SWITCHLAB_SNMP_PORT"] == "1161"
    assert parsed["SWITCHLAB_COA_PORT"] == "13799"


def test_shell_and_powershell_wrappers() -> None:
    sh_path = REPO_ROOT / "switchlab.sh"
    ps_path = REPO_ROOT / "switchlab.ps1"
    assert sh_path.exists()
    assert ps_path.exists()
    assert os.access(sh_path, os.X_OK)

    check = subprocess.run(["sh", "-n", str(sh_path)], capture_output=True, text=True, check=False)
    assert check.returncode == 0, check.stderr
    assert "scripts/switchlab_cli.py" in ps_path.read_text(encoding="utf-8")


class EnvRecorder:
    def __init__(self, rc: int = 0) -> None:
        self.calls: list[tuple[list[str], Path, dict[str, str] | None]] = []
        self.rc = rc

    def __call__(self, cmd: Sequence[str], cwd: Path, env: dict[str, str] | None = None) -> int:
        self.calls.append((list(cmd), cwd, env))
        return self.rc


def test_host_storage_dirs_and_uid_gid_injection_non_root_posix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stat

    monkeypatch.delenv("SWITCHLAB_UID", raising=False)
    monkeypatch.delenv("SWITCHLAB_GID", raising=False)
    monkeypatch.delenv("SWITCHLAB_DATA_DIR", raising=False)
    monkeypatch.delenv("SWITCHLAB_KEY_DIR", raising=False)
    monkeypatch.setattr(cli.os, "getuid", lambda: 1042, raising=False)
    monkeypatch.setattr(cli.os, "getgid", lambda: 1043, raising=False)

    # Zero-setup `up` creates ./data & ./secrets (0700) and injects host UID:GID into compose env.
    rec = EnvRecorder()
    assert cli.main(["up"], repo_root=tmp_path, runner=rec, is_tty=False) == 0
    assert (tmp_path / "data").is_dir()
    assert (tmp_path / "secrets").is_dir()
    assert stat.S_IMODE((tmp_path / "secrets").stat().st_mode) == 0o700
    assert rec.calls == [(["docker", "compose", "up", "-d"], tmp_path, {"SWITCHLAB_UID": "1042", "SWITCHLAB_GID": "1043"})]

    # `rebuild` also prepares custom bind-mount directories and preserves explicit UID/GID in .env.
    custom_data = tmp_path / "state-dir"
    custom_key = tmp_path / "key-dir"
    (tmp_path / ".env").write_text(
        f"SWITCHLAB_DATA_DIR={custom_data}\n"
        f"SWITCHLAB_KEY_DIR={custom_key}\n"
        "SWITCHLAB_UID=2001\n"
        "SWITCHLAB_GID=2002\n",
        encoding="utf-8",
    )
    rec2 = EnvRecorder()
    assert cli.main(["rebuild"], repo_root=tmp_path, runner=rec2, is_tty=False) == 0
    assert custom_data.is_dir()
    assert custom_key.is_dir()
    assert stat.S_IMODE(custom_key.stat().st_mode) == 0o700
    assert rec2.calls == [(["docker", "compose", "up", "--build", "-d"], tmp_path, None)]

    # `setup-host` records SWITCHLAB_UID/GID in .env and prepares host dirs (not on --dry-run).
    dry_root = tmp_path / "dry"
    dry_root.mkdir()
    assert cli.main(["setup-host", "--bind", "192.0.2.10", "--dry-run"], repo_root=dry_root, runner=EnvRecorder(), is_tty=False) == 0
    assert not (dry_root / "data").exists()
    assert not (dry_root / "secrets").exists()

    setup_root = tmp_path / "setup"
    setup_root.mkdir()
    assert cli.main(["setup-host", "--bind", "192.0.2.10"], repo_root=setup_root, runner=EnvRecorder(), is_tty=False) == 0
    assert (setup_root / "data").is_dir()
    assert (setup_root / "secrets").is_dir()
    assert stat.S_IMODE((setup_root / "secrets").stat().st_mode) == 0o700
    parsed = cli.parse_env_file(setup_root / ".env")
    assert parsed["SWITCHLAB_UID"] == "1042"
    assert parsed["SWITCHLAB_GID"] == "1043"


def test_host_storage_root_keeps_non_root_10001_and_chowns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stat

    monkeypatch.delenv("SWITCHLAB_UID", raising=False)
    monkeypatch.delenv("SWITCHLAB_GID", raising=False)
    monkeypatch.delenv("SWITCHLAB_DATA_DIR", raising=False)
    monkeypatch.delenv("SWITCHLAB_KEY_DIR", raising=False)
    monkeypatch.setattr(cli.os, "getuid", lambda: 0, raising=False)
    monkeypatch.setattr(cli.os, "getgid", lambda: 0, raising=False)
    chown_calls: list[tuple[Path, int, int]] = []
    monkeypatch.setattr(cli.os, "chown", lambda p, u, g: chown_calls.append((Path(p), u, g)), raising=False)

    # Stale 0 values in .env must be stripped on setup and never passed to the container.
    (tmp_path / ".env").write_text("SWITCHLAB_UID=0\nSWITCHLAB_GID=0\n", encoding="utf-8")
    rec = EnvRecorder()
    assert cli.main(["setup-bridge", "--count", "2", "--up"], repo_root=tmp_path, runner=rec, is_tty=False) == 0
    parsed = cli.parse_env_file(tmp_path / ".env")
    assert "SWITCHLAB_UID" not in parsed
    assert "SWITCHLAB_GID" not in parsed
    assert (tmp_path / "data").is_dir()
    assert (tmp_path / "secrets").is_dir()
    assert stat.S_IMODE((tmp_path / "secrets").stat().st_mode) == 0o700
    assert (tmp_path / "data", 10001, 10001) in chown_calls
    assert (tmp_path / "secrets", 10001, 10001) in chown_calls
    assert rec.calls == [(["docker", "compose", "up", "--build", "-d"], tmp_path, {"SWITCHLAB_UID": "10001", "SWITCHLAB_GID": "10001"})]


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


def test_reset_password_clears_admin_hash_without_wiping_switch_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from cryptography.fernet import Fernet
    from switchlab.engine import Engine
    from switchlab.models import initial_configuration
    from switchlab.storage import Store

    monkeypatch.delenv("SWITCHLAB_DATA_DIR", raising=False)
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

    (tmp_path / ".env").write_text(
        f"COMPOSE_FILE=compose.host.yaml\nSWITCHLAB_DATA_DIR={data_dir}\n",
        encoding="utf-8",
    )

    rec = Recorder()
    # --dry-run does not modify switch.db
    assert cli.main(["reset-password", "--dry-run"], repo_root=tmp_path, runner=rec, is_tty=False) == 0
    assert "[dry-run] Would clear kv['admin_hash']" in capsys.readouterr().out
    check_store = Store(str(db_path), key)
    try:
        assert check_store.administrator_hash() == "argon2-hash-placeholder"
    finally:
        check_store.close()

    # Interactive menu option 9 declined keeps admin_hash intact
    _feed_inputs(monkeypatch, ["9", "n"])
    assert cli.main([], repo_root=tmp_path, runner=rec, is_tty=True) == 0
    check_store = Store(str(db_path), key)
    try:
        assert check_store.administrator_hash() == "argon2-hash-placeholder"
    finally:
        check_store.close()

    # Real reset-password clears only admin_hash and preserves switch config + engine identity
    assert cli.main(["reset-password"], repo_root=tmp_path, runner=rec, is_tty=False) == 0
    assert "Cleared administrator password" in capsys.readouterr().out
    reopened = Store(str(db_path), key)
    try:
        assert reopened.administrator_hash() is None
        loaded = reopened.load()
        assert loaded is not None and loaded.switch.name == "Preserved Core Switch"
        assert reopened.get("engine_identity") == eid.hex()
        assert reopened.get("engine_boots") == boots
        # Re-create admin password via normal first-run setup path, then test interactive confirm "y"
        assert reopened.create_administrator("argon2-hash-second") is True
    finally:
        reopened.close()

    _feed_inputs(monkeypatch, ["9", "y"])
    assert cli.main([], repo_root=tmp_path, runner=rec, is_tty=True) == 0
    assert "Cleared administrator password" in capsys.readouterr().out

    # Second run is idempotent when admin_hash is already cleared
    assert cli.main(["reset-password", "--db", str(db_path)], repo_root=tmp_path, runner=rec, is_tty=False) == 0
    assert "No administrator password was set" in capsys.readouterr().out

    # Missing database returns non-zero with a clear error
    missing_rc = cli.main(
        ["reset-password", "--db", str(tmp_path / "missing.db")],
        repo_root=tmp_path,
        runner=rec,
        is_tty=False,
    )
    assert missing_rc == 1
    assert "database not found" in capsys.readouterr().err


def _mock_git_subprocess(
    monkeypatch: pytest.MonkeyPatch,
    *,
    toplevel_rc: int = 0,
    toplevel_out: str = "",
    toplevel_err: str = "",
    status_rc: int = 0,
    status_out: str = "",
    status_err: str = "",
    head_shas: Sequence[str] | None = None,
    head_rc: int = 0,
    raise_not_found: bool = False,
) -> list[tuple[list[str], str | None]]:
    seen: list[tuple[list[str], str | None]] = []
    head_calls = 0

    def fake_run(cmd: Sequence[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        nonlocal head_calls
        cmd_list = list(cmd)
        cwd = kwargs.get("cwd")
        seen.append((cmd_list, str(cwd) if cwd is not None else None))
        if raise_not_found:
            raise FileNotFoundError(2, "No such file or directory", cmd_list[0])
        if cmd_list[:3] == ["git", "rev-parse", "--show-toplevel"]:
            return subprocess.CompletedProcess(cmd_list, toplevel_rc, toplevel_out, toplevel_err)
        if cmd_list[:3] == ["git", "rev-parse", "HEAD"]:
            head_calls += 1
            if head_rc != 0:
                return subprocess.CompletedProcess(cmd_list, head_rc, "", "fatal: bad revision 'HEAD'\n")
            if head_shas is not None:
                sha = head_shas[min(head_calls - 1, len(head_shas) - 1)]
            else:
                sha = f"{head_calls:040x}"
            return subprocess.CompletedProcess(cmd_list, 0, f"{sha}\n", "")
        if cmd_list[:2] == ["git", "status"]:
            return subprocess.CompletedProcess(cmd_list, status_rc, status_out, status_err)
        raise AssertionError(f"Unexpected subprocess.run command: {cmd_list}")

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    return seen


def test_update_clean_pulls_and_reinvokes_fresh_cli_rebuild(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _mock_git_subprocess(monkeypatch, toplevel_out=f"{tmp_path}\n", status_out="")
    rec = Recorder()

    # Fallback to loaded script path when repo_root has no scripts/switchlab_cli.py copy
    rc = cli.main(["update"], repo_root=tmp_path, runner=rec, is_tty=False)
    assert rc == 0
    assert seen == [
        (["git", "rev-parse", "--show-toplevel"], str(tmp_path)),
        (["git", "status", "--porcelain", "--untracked-files=no"], str(tmp_path)),
        (["git", "rev-parse", "HEAD"], str(tmp_path)),
        (["git", "rev-parse", "HEAD"], str(tmp_path)),
    ]
    assert rec.calls == [
        (["git", "pull", "--ff-only"], tmp_path),
        ([sys.executable, str(SCRIPT_PATH.resolve()), "rebuild"], tmp_path),
    ]

    # When repo_root contains scripts/switchlab_cli.py, invoke that freshly pulled file
    local_cli = tmp_path / "scripts" / "switchlab_cli.py"
    local_cli.parent.mkdir(parents=True)
    local_cli.write_text("# updated cli\n", encoding="utf-8")
    rec2 = Recorder()
    rc2 = cli.main(["update"], repo_root=tmp_path, runner=rec2, is_tty=False)
    assert rc2 == 0
    assert rec2.calls == [
        (["git", "pull", "--ff-only"], tmp_path),
        ([sys.executable, str(local_cli.resolve()), "rebuild"], tmp_path),
    ]


def test_update_skips_rebuild_when_already_up_to_date_and_force_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    sha = "abcdef1234567890abcdef1234567890abcdef12"
    _mock_git_subprocess(monkeypatch, toplevel_out=f"{tmp_path}\n", status_out="", head_shas=(sha, sha))
    rec = Recorder()
    rc = cli.main(["update"], repo_root=tmp_path, runner=rec, is_tty=False)
    assert rc == 0
    assert rec.calls == [(["git", "pull", "--ff-only"], tmp_path)]
    assert "Already up to date (abcdef1); skipping rebuild." in capsys.readouterr().out

    # --force still runs rebuild even when HEAD did not change
    rec_force = Recorder()
    rc_force = cli.main(["update", "--force"], repo_root=tmp_path, runner=rec_force, is_tty=False)
    assert rc_force == 0
    assert rec_force.calls == [
        (["git", "pull", "--ff-only"], tmp_path),
        ([sys.executable, str(SCRIPT_PATH.resolve()), "rebuild"], tmp_path),
    ]


def test_update_refuses_dirty_tracked_working_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _mock_git_subprocess(
        monkeypatch,
        toplevel_out=f"{tmp_path}\n",
        status_out=" M README.md\nA  scripts/extra.py\n",
    )
    rec = Recorder()
    rc = cli.main(["update"], repo_root=tmp_path, runner=rec, is_tty=False)
    assert rc == 1
    assert rec.calls == []
    err = capsys.readouterr().err
    assert "uncommitted local modifications" in err
    assert "README.md" in err
    assert "scripts/extra.py" in err


def test_update_fails_when_git_missing_or_not_a_repo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # git binary missing from PATH
    _mock_git_subprocess(monkeypatch, raise_not_found=True)
    rec = Recorder()
    assert cli.main(["update"], repo_root=tmp_path, runner=rec, is_tty=False) == 1
    assert rec.calls == []
    assert "'git' was not found in PATH" in capsys.readouterr().err

    # Directory is not a git repository
    _mock_git_subprocess(
        monkeypatch,
        toplevel_rc=128,
        toplevel_err="fatal: not a git repository (or any of the parent directories): .git\n",
    )
    assert cli.main(["update"], repo_root=tmp_path, runner=rec, is_tty=False) == 1
    assert rec.calls == []
    assert "not a Git repository" in capsys.readouterr().err

    # Directory is nested inside an unrelated parent git repository
    nested = tmp_path / "extracted-tarball"
    nested.mkdir()
    _mock_git_subprocess(monkeypatch, toplevel_out=f"{tmp_path}\n")
    assert cli.main(["update"], repo_root=nested, runner=rec, is_tty=False) == 1
    assert rec.calls == []
    assert "not the root of a Git checkout" in capsys.readouterr().err


def test_update_stops_on_pull_failure_and_propagates_rebuild_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _mock_git_subprocess(monkeypatch, toplevel_out=f"{tmp_path}\n", status_out="")

    # Non-fast-forward / missing upstream pull failure must NOT run rebuild
    pull_fail_rec = Recorder(rc=128)
    rc = cli.main(["update"], repo_root=tmp_path, runner=pull_fail_rec, is_tty=False)
    assert rc == 128
    assert pull_fail_rec.calls == [(["git", "pull", "--ff-only"], tmp_path)]
    err = capsys.readouterr().err
    assert "git pull --ff-only" in err
    assert "exit code 128" in err

    # Rebuild failure after a clean pull propagates non-zero exit code
    calls: list[tuple[list[str], Path]] = []

    def pull_ok_rebuild_fail(cmd: Sequence[str], cwd: Path) -> int:
        cmd_list = list(cmd)
        calls.append((cmd_list, cwd))
        return 0 if cmd_list[:2] == ["git", "pull"] else 3

    rc2 = cli.main(["update"], repo_root=tmp_path, runner=pull_ok_rebuild_fail, is_tty=False)
    assert rc2 == 3
    assert calls == [
        (["git", "pull", "--ff-only"], tmp_path),
        ([sys.executable, str(SCRIPT_PATH.resolve()), "rebuild"], tmp_path),
    ]


def test_interactive_menu_update_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _mock_git_subprocess(monkeypatch, toplevel_out=f"{tmp_path}\n", status_out="")

    # Unconfigured menu: choice 3 dispatches update; choice 0 quits
    _feed_inputs(monkeypatch, ["3"])
    rec_unconf = Recorder()
    assert cli.main([], repo_root=tmp_path, runner=rec_unconf, is_tty=True) == 0
    assert rec_unconf.calls == [
        (["git", "pull", "--ff-only"], tmp_path),
        ([sys.executable, str(SCRIPT_PATH.resolve()), "rebuild"], tmp_path),
    ]
    assert "3) Update (git pull + rebuild if updated)" in capsys.readouterr().out

    _feed_inputs(monkeypatch, ["0"])
    rec_quit = Recorder()
    assert cli.main([], repo_root=tmp_path, runner=rec_quit, is_tty=True) == 0
    assert rec_quit.calls == []

    # Configured menu: choice 3 dispatches update right alongside Rebuild
    (tmp_path / ".env").write_text("COMPOSE_FILE=compose.yaml\n", encoding="utf-8")
    _feed_inputs(monkeypatch, ["3"])
    rec_conf = Recorder()
    assert cli.main([], repo_root=tmp_path, runner=rec_conf, is_tty=True) == 0
    assert rec_conf.calls == [
        (["git", "pull", "--ff-only"], tmp_path),
        ([sys.executable, str(SCRIPT_PATH.resolve()), "rebuild"], tmp_path),
    ]
    out = capsys.readouterr().out
    assert "2) Rebuild" in out
    assert "3) Update (git pull + rebuild if updated)" in out


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_update_real_git_checkout_pulls_ignores_untracked_and_runs_updated_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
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
    clone = tmp_path / "clone"
    marker = tmp_path / "rebuild-marker.txt"

    git(tmp_path, "init", "--bare", str(remote))
    git(tmp_path, "clone", str(remote), str(upstream))
    git(upstream, "config", "user.name", "Switch Lab Test")
    git(upstream, "config", "user.email", "test@example.invalid")

    (upstream / "scripts").mkdir()
    (upstream / "README.md").write_text("v1\n", encoding="utf-8")
    (upstream / "scripts" / "switchlab_cli.py").write_text(
        "import sys\nraise SystemExit(99)\n",
        encoding="utf-8",
    )
    git(upstream, "add", ".")
    git(upstream, "commit", "-m", "v1")
    git(upstream, "push", "-u", "origin", "HEAD")

    git(tmp_path, "clone", str(remote), str(clone))
    git(clone, "config", "user.name", "Switch Lab Test")
    git(clone, "config", "user.email", "test@example.invalid")

    # Add untracked runtime files (.env, override, data, secrets) — must NOT block update
    (clone / ".env").write_text("SWITCHLAB_HTTP_PORT=8080\n", encoding="utf-8")
    (clone / "compose.multi.override.yaml").write_text("services: {}\n", encoding="utf-8")
    (clone / "data").mkdir()
    (clone / "data" / "switch.db").write_text("local-db", encoding="utf-8")
    (clone / "secrets").mkdir()
    (clone / "secrets" / "config.key").write_text("local-key", encoding="utf-8")

    # Push v2 upstream where the updated CLI's `rebuild` records proof of execution
    (upstream / "README.md").write_text("v2\n", encoding="utf-8")
    (upstream / "scripts" / "switchlab_cli.py").write_text(
        "import pathlib, sys\n"
        "assert sys.argv[1:] == ['rebuild'], sys.argv\n"
        f"pathlib.Path({str(marker)!r}).write_text('rebuilt-by-v2', encoding='utf-8')\n",
        encoding="utf-8",
    )
    git(upstream, "commit", "-am", "v2")
    git(upstream, "push")

    rc = cli.main(["update"], repo_root=clone, runner=cli.default_runner, is_tty=False)
    assert rc == 0
    assert (clone / "README.md").read_text(encoding="utf-8") == "v2\n"
    assert marker.read_text(encoding="utf-8") == "rebuilt-by-v2"
    assert (clone / ".env").read_text(encoding="utf-8") == "SWITCHLAB_HTTP_PORT=8080\n"
    assert (clone / "data" / "switch.db").read_text(encoding="utf-8") == "local-db"
    assert (clone / "secrets" / "config.key").read_text(encoding="utf-8") == "local-key"

    # Re-running update when already up to date skips rebuild
    head_v2 = git(clone, "rev-parse", "HEAD")
    marker.unlink()
    capsys.readouterr()
    rc_noop = cli.main(["update"], repo_root=clone, runner=cli.default_runner, is_tty=False)
    assert rc_noop == 0
    assert not marker.exists()
    assert f"Already up to date ({head_v2[:7]}); skipping rebuild." in capsys.readouterr().out

    # --force rebuilds even when already up to date
    rc_force = cli.main(["update", "--force"], repo_root=clone, runner=cli.default_runner, is_tty=False)
    assert rc_force == 0
    assert marker.read_text(encoding="utf-8") == "rebuilt-by-v2"

    # Dirty tracked file must refuse before pulling v3
    (upstream / "README.md").write_text("v3\n", encoding="utf-8")
    git(upstream, "commit", "-am", "v3")
    git(upstream, "push")

    (clone / "README.md").write_text("local-uncommitted-edit\n", encoding="utf-8")
    marker.unlink()
    rc_dirty = cli.main(["update"], repo_root=clone, runner=cli.default_runner, is_tty=False)
    assert rc_dirty == 1
    assert not marker.exists()
    assert (clone / "README.md").read_text(encoding="utf-8") == "local-uncommitted-edit\n"
    assert "README.md" in capsys.readouterr().err

    # Diverged local commit must fail non-fast-forward without invoking rebuild
    git(clone, "checkout", "--", "README.md")
    (clone / "README.md").write_text("local-commit\n", encoding="utf-8")
    git(clone, "commit", "-am", "local diverge")
    rc_diverge = cli.main(["update"], repo_root=clone, runner=cli.default_runner, is_tty=False)
    assert rc_diverge != 0
    assert not marker.exists()
    assert "git pull --ff-only" in capsys.readouterr().err

    # Plain non-git directory fails cleanly
    plain_dir = tmp_path / "plain"
    plain_dir.mkdir()
    assert cli.main(["update"], repo_root=plain_dir, runner=cli.default_runner, is_tty=False) == 1
    assert "not a Git repository" in capsys.readouterr().err

    # Local git repo with no upstream branch fails cleanly with guidance
    no_upstream = tmp_path / "no-upstream"
    no_upstream.mkdir()
    git(no_upstream, "init")
    git(no_upstream, "config", "user.name", "Switch Lab Test")
    git(no_upstream, "config", "user.email", "test@example.invalid")
    (no_upstream / "README.md").write_text("init\n", encoding="utf-8")
    git(no_upstream, "add", "README.md")
    git(no_upstream, "commit", "-m", "init")
    assert cli.main(["update"], repo_root=no_upstream, runner=cli.default_runner, is_tty=False) != 0
    assert "git pull --ff-only" in capsys.readouterr().err
