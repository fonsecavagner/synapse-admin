# Copyright (C) 2026 Synapse Admin Project
# SPDX-License-Identifier: AGPL-3.0-only
"""Regressões do scripts/install_protection.sh (menus, set -e e firewall no boot).

O menu era impresso em stdout dentro de "$(ask_choice ...)" e acabava
capturado como resposta (a opção digitada era ignorada e os padrões
aplicados em silêncio). Também morria com set -e quando o .env não tinha
SYNAPSE_LOG_DIR. Estes testes prendem as correções.
"""
from __future__ import annotations

import os
import pty
import re
import select
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "install_protection.sh"


def _src() -> str:
    return SCRIPT.read_text(encoding="utf-8")


def test_syntax_ok():
    assert subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True).returncode == 0


def test_say_does_not_pipe_through_tee():
    src = _src()
    say_line = next(l for l in src.splitlines() if l.startswith("say()"))
    assert "tee" not in say_line


def test_menu_ui_goes_to_terminal_not_stdout():
    src = _src()
    ui_line = next(l for l in src.splitlines() if l.startswith("ui()"))
    assert "/dev/tty" in ui_line
    body = src[src.index("ask_choice() {"): src.index("ask_yes_no() {")]
    prompt_lines = [l for l in body.splitlines() if "Como" in l or "[$((i+1))]" in l]
    assert prompt_lines and all("ui " in l for l in prompt_lines)


def test_env_value_survives_missing_key():
    src = _src()
    fn = src[src.index("env_value() {"):]
    fn = fn[: fn.index("\n}")]
    assert "|| true" in fn


def test_firewall_boot_unit():
    src = _src()
    assert "/etc/systemd/system/synapse-firewall.service" in src
    assert "< /etc/iptables/rules.v4" in src and "iptables-restore" in src
    assert "Before=network-pre.target shutdown.target" in src
    assert "systemctl enable synapse-firewall.service" in src


def test_choice_answer_is_returned_and_question_visible(tmp_path):
    """Roda ask_choice num terminal real e confere a resposta capturada."""
    harness = tmp_path / "h.sh"
    src = _src()
    start = src.index("c_reset=")
    end = src.index("for arg in")
    funcs = src[src.index("ask_choice() {"):src.index("public_host_from_env() {")]
    harness.write_text(
        f'LOG_FILE="{tmp_path}/log.txt"; ASSUME_YES=0\n'
        f"{src[start:end]}\n{funcs}\n"
        f"r=\"$(ask_choice 'Qual firewall usar?' '1' ufw iptables)\"; echo \"RES=$r\"\n",
        encoding="utf-8",
    )
    master, slave = pty.openpty()
    proc = subprocess.Popen(["bash", str(harness)], stdin=slave, stdout=slave,
                            stderr=slave, start_new_session=True)
    os.close(slave)
    out = b""
    t0 = time.time()
    sent = False
    while time.time() - t0 < 10:
        r, _, _ = select.select([master], [], [], 0.2)
        if r:
            try:
                out += os.read(master, 4096)
            except OSError:
                break
        elif not sent and b"Escolha" in out:
            os.write(master, b"2\n")
            sent = True
        if proc.poll() is not None:
            break
    proc.kill()
    os.close(master)
    text = re.sub(r"\x1b\[[0-9;]*m", "", out.decode(errors="replace"))
    assert "Qual firewall usar?" in text
    assert "[2] iptables" in text
    assert "escolhido: [2] iptables" in text
    assert "RES=2" in text
