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


def _fn(name: str) -> str:
    src = _src()
    start = src.index(f"{name}() {{")
    end = src.index("\n}\n", start) + 3
    return src[start:end]


def test_logs_step_runs_before_fail2ban():
    src = _src()
    assert src.index("install_logs\n") < src.index("install_fail2ban ||")
    assert "ensure_jail_logs\n" in src
    jail_fn = _fn("ensure_jail_logs")
    assert 'logpath' in jail_fn and "[[ -e \"$f\" ]] || : > \"$f\"" in jail_fn


def test_letsencrypt_prep_and_port80():
    src = _src()
    assert "prepare_letsencrypt() {" in src
    assert "Preparar o Let's Encrypt agora?" in src
    assert '[[ "$NGINX_CERT_KIND" == "letsencrypt" ]] && PORTS=(80 "${PORTS[@]}")' in src
    ipt = _fn("apply_iptables")
    assert "--dport 80" in ipt  # 80 de qualquer origem antes do DROP
    ufw = _fn("apply_ufw")
    assert '[[ "$p" == 80 ]] && continue' in ufw


def test_nginx_failure_restores_direct_binds():
    src = _src()
    assert "SYNAPSE_STREAMLIT_BIND=0.0.0.0#" in src  # .env volta ao modo direto


def test_systemd_units_installed_with_project_paths(tmp_path):
    import shutil
    import subprocess

    proj = tmp_path / "proj"
    (proj / "scripts").mkdir(parents=True)
    (proj / "systemd").mkdir()
    for unit in ("synapse-admin.service", "synapse-backup-worker.service"):
        shutil.copy(ROOT / "systemd" / unit, proj / "systemd" / unit)
    unit_dir = tmp_path / "units"
    unit_dir.mkdir()
    harness = tmp_path / "u.sh"
    harness.write_text(
        "set -euo pipefail\n"
        f"DRY_RUN=0; LOG_FILE={tmp_path}/log.txt; BACKUP_DIR={tmp_path}/bk\n"
        f"PROJECT_DIR={proj}; UNIT_DIR={unit_dir}; SERVICE_OWNER=svc; SERVICE_GROUP=svcgrp\n"
        'say(){ printf "%s\\n" "$*"; }; ok(){ printf "%s\\n" "$*"; }; warn(){ printf "AVISO %s\\n" "$*"; }\n'
        'backup_path(){ :; }\n'
        + _fn("install_systemd_units")
        + "\ninstall_systemd_units\n",
        encoding="utf-8",
    )
    out = subprocess.run(["bash", str(harness)], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    admin = (unit_dir / "synapse-admin.service").read_text()
    worker = (unit_dir / "synapse-backup-worker.service").read_text()
    assert "User=svc" in admin and "Group=svcgrp" in admin
    assert f"WorkingDirectory={proj}" in admin and f"ExecStart={proj}/run_https.sh" in admin
    assert f"{proj}/.venv/bin/python {proj}/backup_worker.py" in worker
    assert "/opt/Synapse" not in admin + worker
    # segunda execução: mantém a existente sem sobrescrever
    out = subprocess.run(["bash", str(harness)], capture_output=True, text=True)
    assert out.returncode == 0 and "já instalada" in out.stdout


def _extract_fn(src: str, name: str) -> str:
    m = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", src, re.S | re.M)
    assert m, name
    return m.group(0)


def _run_cert(tmp_path: Path, dry_run: int = 0) -> subprocess.CompletedProcess:
    src = _src()
    funcs = "".join(_extract_fn(src, n) for n in ("public_host_from_env", "env_value", "ensure_self_signed_cert"))
    script = tmp_path / "run.sh"
    script.write_text(
        "set -euo pipefail\n"
        "c_red= c_green= c_yellow= c_blue= c_reset=\n"
        'say(){ printf "%s\\n" "$*"; }\n'
        'ok(){ say "OK $*"; }; warn(){ say "WARN $*"; }; info(){ say "INFO $*"; }\n'
        'ask_yes_no(){ echo "sim"; }; backup_path(){ :; }\n'
        f"PROJECT_DIR={tmp_path}/proj; LOG_FILE={tmp_path}/log.txt; DRY_RUN={dry_run}\n"
        "ASSUME_YES=1; SERVICE_OWNER=ubuntu; SERVICE_GROUP=ubuntu\n"
        + funcs
        + "ensure_self_signed_cert\n",
        encoding="utf-8",
    )
    return subprocess.run(["bash", str(script)], capture_output=True, text=True, timeout=60)


def test_self_signed_cert_created_for_365_days(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".env").write_text("PUBLIC_APP_URL=https://monitor.exemplo.com\n", encoding="utf-8")
    res = _run_cert(tmp_path)
    assert res.returncode == 0, res.stderr
    cert, key = proj / "tls" / "server.crt", proj / "tls" / "server.key"
    assert cert.is_file() and key.is_file()
    assert oct(key.stat().st_mode & 0o777) == "0o600"
    check = subprocess.run(["openssl", "x509", "-in", str(cert), "-noout", "-checkend", str(364 * 86400)],
                           capture_output=True, text=True)
    assert check.returncode == 0, "certificado válido por menos de 364 dias"
    text = subprocess.run(["openssl", "x509", "-in", str(cert), "-noout", "-subject", "-ext", "subjectAltName"],
                          capture_output=True, text=True).stdout
    assert "CN = monitor.exemplo.com" in text
    assert "DNS:localhost" in text and "IP Address:127.0.0.1" in text
    # segundo run não sobrescreve
    before = cert.read_bytes()
    res2 = _run_cert(tmp_path)
    assert "mantido" in res2.stdout and cert.read_bytes() == before


def test_self_signed_cert_respects_existing_paths_and_dry_run(tmp_path):
    proj = tmp_path / "proj"
    (proj / "tls").mkdir(parents=True)
    (proj / ".env").write_text(f"TLS_CERT_PATH={proj}/tls/meu.crt\nTLS_KEY_PATH={proj}/tls/meu.key\n", encoding="utf-8")
    res = _run_cert(tmp_path, dry_run=1)
    assert "[dry-run]" in res.stdout and not (proj / "tls" / "meu.crt").exists()


def test_own_cert_branch_allows_dry_run_without_cert():
    src = _src()
    assert "certificado simulado em $cert" in src


def test_nginx_health_not_blocked():
    """O navegador consulta /_stcore/health; deny all aqui dava 403 no painel."""
    conf = (ROOT / "deploy" / "nginx" / "synapse-admin.conf").read_text(encoding="utf-8")
    block = conf[conf.index("location = /_stcore/health"):]
    block = block[: block.index("}")]
    assert "proxy_pass https://synapse_streamlit" in block
    assert "deny all" not in block


def test_nginx_blocks_exploit_probes():
    """Worm React2Shell/Lilith pediu /@fs/proc/self/environ e recebeu 200 (index)."""
    # 1.6.43: o bloqueio saiu dos "location ~*" e virou um mapa ($synapse_probe)
    # avaliado no nível do server, nas portas 80, 443 e 443 default (421).
    http = (ROOT / "deploy" / "nginx" / "synapse-http.conf").read_text(encoding="utf-8")
    line = next(l for l in http.splitlines() if l.strip().startswith("~*") and "@fs" in l)
    # "^.*" no começo: "^\.*" (só pontos) nunca alcançaria "/@fs".
    assert line.split()[0].startswith('~*^.*('), line
    for probe in ("@fs", "@id", "_next", "__vite", "/proc/(self", "/\\.env", "wp-(admin", "\\.php", "actuator", "etc/passwd"):
        assert probe in line, probe
    # nenhuma rota legítima do Streamlit fica no bloqueio
    for legit in ("_stcore", "static", "~/"):
        assert legit not in line
    conf = (ROOT / "deploy" / "nginx" / "synapse-admin.conf").read_text(encoding="utf-8")
    assert conf.count("if ($synapse_probe)") >= 3  # 80, 443 e 443 default
    assert "location ~*" not in conf


def test_fail2ban_exploit_jail():
    jail = (ROOT / "deploy" / "fail2ban" / "jail.d" / "synapse.local").read_text(encoding="utf-8")
    assert "[synapse-exploit]" in jail and "bantime   = 1w" in jail.split("[synapse-exploit]")[1]
    # Lê as portas 443 e 80 (logpath com continuação indentada)
    exploit = jail.split("[synapse-exploit]")[1]
    assert "/var/log/nginx/synapse_access.log\n            /var/log/nginx/synapse_access80.log" in exploit
    flt = (ROOT / "deploy" / "fail2ban" / "filter.d" / "synapse-exploit.conf").read_text(encoding="utf-8")
    assert "<HOST> - " in flt and "@fs/" in flt
    inst = (ROOT / "scripts" / "install_protection.sh").read_text(encoding="utf-8")
    assert "filter.d/synapse-exploit.conf" in inst
    assert "filter.d/synapse-scan.conf" in inst


def test_fail2ban_exploit_filter_matches(tmp_path):
    import shutil
    import tempfile
    rx = shutil.which("fail2ban-regex")
    if not rx:
        import pytest
        pytest.skip("fail2ban-regex não instalado")
    log = tmp_path / "a.log"
    log.write_text(
        '15.204.221.106 - [29/Dec/2026:21:51:44 -0300] "GET /@fs/proc/self/environ HTTP/1.1" status=200 body_bytes=2943 req_time=0.042 "-"\n'
        '15.204.221.106 - [29/Dec/2026:21:51:45 -0300] "GET /console/@fs/proc/self/environ HTTP/1.1" status=200 body_bytes=2943 req_time=0.042 "-"\n'
        '10.0.0.2 - [29/Dec/2026:21:51:45 -0300] "GET /chamados?id=3 HTTP/2.0" status=200 body_bytes=100 req_time=0.01 "-"\n'
        '10.0.0.2 - [29/Dec/2026:21:51:45 -0300] "GET /_stcore/host-config HTTP/2.0" status=200 body_bytes=100 req_time=0.01 "-"\n'
    )
    r = subprocess.run([rx, str(log), str(ROOT / "deploy" / "fail2ban" / "filter.d" / "synapse-exploit.conf")],
                       capture_output=True, text=True)
    assert "2 matched, 2 missed" in r.stdout, r.stdout[-800:]
