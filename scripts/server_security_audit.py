#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Auditoria de segurança do servidor Synapse Admin (somente leitura).

Uso no servidor (recomendado como root para ler systemd, fail2ban e postgres):

    sudo /opt/Synapse/.venv/bin/python /opt/Synapse/scripts/server_security_audit.py
    sudo ... server_security_audit.py --json /root/synapse-audit.json

O script não altera nada: só coleta configuração, portas, TLS, cabeçalhos HTTP,
firewall, fail2ban, sysctl, systemd, PostgreSQL e permissões de arquivos, e
classifica cada item em OK / ATENÇÃO / FALHA. Use --host para checar o nome
público usado no navegador (TLS e cabeçalhos), por padrão 127.0.0.1.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import re
from urllib.parse import urlsplit
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
PORTAL = 8501
AGENT_API = 8766
GATEWAY = 8767

RESULTS: list[dict] = []


def add(category: str, item: str, status: str, detail: str, fix: str = "") -> None:
    RESULTS.append({"categoria": category, "item": item, "status": status, "detalhe": detail, "correcao": fix})


def run(cmd: list[str] | str, timeout: int = 15) -> tuple[int, str]:
    try:
        proc = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True,
                              timeout=timeout, stdin=subprocess.DEVNULL)
        return proc.returncode, (proc.stdout + proc.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, f"{type(exc).__name__}: {exc}"


def read_text(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def mode_str(path: Path) -> str:
    try:
        return stat.filemode(path.lstat().st_mode)
    except OSError:
        return "---------"


def audit_os() -> None:
    osr = platform.platform()
    add("Sistema", "Versão do sistema", "OK", osr)
    code, out = run("lsb_release -ds 2>/dev/null || cat /etc/os-release | grep PRETTY")
    if out:
        add("Sistema", "Distribuição", "OK", out.splitlines()[0])
    code, out = run("apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep -c '^Inst .*security'")
    try:
        pending = int(out.strip() or "0")
    except ValueError:
        pending = -1
    if pending == 0:
        add("Sistema", "Atualizações de segurança pendentes", "OK", "nenhuma")
    elif pending > 0:
        add("Sistema", "Atualizações de segurança pendentes", "ATENÇÃO", f"{pending} pacote(s)",
            "sudo apt-get update && sudo apt-get upgrade")
    else:
        add("Sistema", "Atualizações de segurança pendentes", "ATENÇÃO", "não foi possível verificar", "sudo apt-get update")


def audit_ports() -> None:
    code, out = run("ss -H -ltn")
    listeners: dict[int, str] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        local = parts[3]
        host, _, port = local.rpartition(":")
        try:
            listeners[int(port)] = host.strip("[]")
        except ValueError:
            continue
    exposed = {p: h for p, h in listeners.items() if h not in {"127.0.0.1", "::1", "localhost"}}
    for name, port in (("Streamlit", PORTAL), ("API de agentes", AGENT_API), ("Gateway de sessão", GATEWAY)):
        host = listeners.get(port)
        if host is None:
            add("Rede", f"Porta {port} ({name})", "ATENÇÃO", "não está escutando",
                "verifique synapse-admin.service")
        elif host in {"127.0.0.1", "::1", "localhost"}:
            add("Rede", f"Porta {port} ({name})", "OK", f"somente loopback ({host})")
        else:
            add("Rede", f"Porta {port} ({name})", "ATENÇÃO", f"escuta em {host} (rede/internet)",
                "modo direto: exija TLS e firewall limitando à LAN; modo recomendado: nginx na 443 e bind em 127.0.0.1")
    risky = {p: h for p, h in exposed.items() if p not in {22, 80, 443, PORTAL, AGENT_API, GATEWAY}}
    if risky:
        add("Rede", "Outras portas expostas", "ATENÇÃO", ", ".join(f"{p}@{h}" for p, h in sorted(risky.items())),
            "feche portas não usadas (ufw/nftables)")


def audit_firewall() -> None:
    code, out = run("ufw status verbose")
    if code == 0 and "Status: active" in out:
        add("Firewall", "UFW", "OK", out.splitlines()[1] if len(out.splitlines()) > 1 else "ativo")
    else:
        code2, out2 = run("nft list ruleset")
        if code2 == 0 and out2.strip():
            add("Firewall", "Firewall", "OK", "nftables com regras ativas")
        else:
            add("Firewall", "Firewall", "FALHA", "nenhum firewall ativo detectado",
                "sudo ufw default deny incoming && sudo ufw allow from 192.168.0.0/16 to any port 22,8501,8766,8767 proto tcp && sudo ufw enable")


def audit_fail2ban() -> None:
    code, out = run("fail2ban-client status")
    if code != 0:
        add("Bloqueio ativo", "fail2ban", "FALHA", "não instalado ou parado",
            "sudo apt-get install -y fail2ban e copie deploy/fail2ban/*")
        return
    jails = re.findall(r"Jail list:\s*(.*)", out)
    jails_list = [j.strip() for j in jails[0].split(",")] if jails else []
    wanted = {"synapse-security", "sshd"}
    missing = wanted - set(jails_list)
    if missing:
        add("Bloqueio ativo", "fail2ban", "ATENÇÃO", f"jails ativas: {', '.join(jails_list) or 'nenhuma'}; faltam: {', '.join(sorted(missing))}",
            "instale deploy/fail2ban/jail.d/synapse.local")
    else:
        add("Bloqueio ativo", "fail2ban", "OK", f"jails: {', '.join(jails_list)}")
    if "synapse-security" in jails_list:
        c2, o2 = run("fail2ban-client status synapse-security")
        m = re.search(r"Currently banned:\s*(\d+)", o2)
        add("Bloqueio ativo", "IPs banidos (synapse-security)", "OK", m.group(1) if m else "0")


def audit_sysctl() -> None:
    expected = {
        "net.ipv4.tcp_syncookies": "1",
        "net.ipv4.conf.all.rp_filter": "1",
        "net.ipv4.conf.all.accept_redirects": "0",
        "kernel.kptr_restrict": None,
        "kernel.dmesg_restrict": None,
        "kernel.yama.ptrace_scope": None,
    }
    bad = []
    for key, want in expected.items():
        value = read_text("/proc/sys/" + key.replace(".", "/")).strip()
        if not value:
            continue
        if want is not None and value != want:
            bad.append(f"{key}={value}")
        elif want is None and value == "0":
            bad.append(f"{key}=0")
    if bad:
        add("Rede/kernel", "sysctl de endurecimento", "ATENÇÃO", ", ".join(bad),
            "sudo cp deploy/sysctl/90-synapse-hardening.conf /etc/sysctl.d/ && sudo sysctl --system")
    else:
        add("Rede/kernel", "sysctl de endurecimento", "OK", "valores recomendados aplicados")


def audit_systemd() -> None:
    props = ["NoNewPrivileges", "ProtectSystem", "ProtectHome", "PrivateTmp", "CapabilityBoundingSet",
             "RestrictAddressFamilies", "SystemCallFilter", "MemoryMax", "MemoryDenyWriteExecute", "User"]
    code, out = run(["systemctl", "show", "synapse-admin.service", *[f"-p={p}" for p in props]])
    if code != 0:
        add("Serviço", "systemd synapse-admin", "FALHA", "unidade não encontrada", "instale systemd/synapse-admin.service")
        return
    values = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    hardened = {
        "NoNewPrivileges": values.get("NoNewPrivileges") == "yes",
        "ProtectSystem": values.get("ProtectSystem") in {"strict", "full"},
        "ProtectHome": values.get("ProtectHome") in {"yes", "true"},
        "PrivateTmp": values.get("PrivateTmp") == "yes",
        "CapabilityBoundingSet": values.get("CapabilityBoundingSet", "").strip() == "",
        "SystemCallFilter": bool(values.get("SystemCallFilter", "").strip()),
        "MemoryMax": values.get("MemoryMax", "infinity") not in {"infinity", ""},
    }
    missing = [k for k, ok in hardened.items() if not ok]
    if missing:
        add("Serviço", "Endurecimento systemd", "ATENÇÃO", "faltam: " + ", ".join(missing),
            "copie deploy/systemd/*.d/90-hardening.conf para /etc/systemd/system/<unidade>.d/ e daemon-reload")
    else:
        add("Serviço", "Endurecimento systemd", "OK", "diretivas aplicadas")
    if values.get("User") in {"root", ""}:
        add("Serviço", "Usuário do serviço", "FALHA", "executa como root", "User=synapse")
    else:
        add("Serviço", "Usuário do serviço", "OK", values.get("User", ""))
    code, out = run(["systemd-analyze", "security", "--no-pager", "synapse-admin.service"], timeout=60)
    m = re.search(r"Overall exposure level.*?([0-9.]+)\s*(OK|MEDIUM|EXPOSED|UNSAFE)?", out)
    if m:
        score = float(m.group(1))
        status = "OK" if score <= 3.0 else ("ATENÇÃO" if score <= 6.0 else "FALHA")
        add("Serviço", "Nota systemd-analyze security", status, f"{score:.1f} ({m.group(2) or '?'})",
            "aplique o drop-in 90-hardening.conf")


def _tls_probe(host: str, port: int) -> dict:
    import warnings
    warnings.filterwarnings("ignore", category=DeprecationWarning)
    result = {"reachable": False, "tls_min": None, "tls13": False, "cipher": None, "cert_days": None, "cert_cn": None}
    for name, ver in (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
                      ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ver
            ctx.maximum_version = ver
            with socket.create_connection((host, port), timeout=4) as raw:
                with ctx.wrap_socket(raw) as tls:
                    result["reachable"] = True
                    cipher = tls.cipher()
                    if name == "TLSv1.3":
                        result["tls13"] = True
                        continue
                    if result["tls_min"] is None:
                        result["tls_min"] = name
                        result["cipher"] = cipher[0] if cipher else None
                    if name in {"TLSv1", "TLSv1.1"}:
                        result.setdefault("weak", []).append(name)
                    der = tls.getpeercert(binary_form=True)
                    try:
                        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
                            fh.write(ssl.DER_cert_to_PEM_cert(der))
                            tmp_name = fh.name
                        decoded = ssl._ssl._test_decode_cert(tmp_name)  # type: ignore[attr-defined]
                        os.unlink(tmp_name)
                        not_after = decoded.get("notAfter")
                        if not_after:
                            exp = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                            result["cert_days"] = (exp - dt.datetime.now(dt.UTC)).days
                        subject = decoded.get("subject") or [[("", "")]]
                        result["cert_cn"] = dict(subject[0]).get("commonName")
                    except (OSError, ValueError, IndexError, AttributeError):
                        pass
        except (ssl.SSLError, OSError):
            if name == "TLSv1.2":
                # sem TLS1.2 mas talvez sem TLS nenhum
                pass
    if not result["reachable"]:
        try:
            with socket.create_connection((host, port), timeout=3):
                result["plain"] = True
        except OSError:
            pass
    return result


def audit_tls(host: str) -> None:
    for name, port in (("Streamlit", PORTAL), ("API de agentes", AGENT_API), ("Gateway", GATEWAY)):
        probe = _tls_probe(host, port)
        if probe.get("plain"):
            add("TLS", f"{name} (porta {port})", "FALHA", "aceita conexão sem TLS",
                "use certificado TLS ou mantenha o serviço atrás do nginx")
            continue
        if not probe["reachable"]:
            add("TLS", f"{name} (porta {port})", "ATENÇÃO", f"sem resposta em {host}:{port}")
            continue
        if probe.get("weak"):
            add("TLS", f"{name} (porta {port})", "FALHA", f"aceita {', '.join(probe['weak'])}",
                "atualize para a versão com TLS mínimo 1.2")
            continue
        detail = f"TLS mínimo {probe['tls_min']}"
        if probe["cipher"]:
            detail += f", cipher {probe['cipher']}"
        if probe["cert_days"] is not None:
            detail += f", certificado expira em {probe['cert_days']} dia(s)"
        status = "OK"
        fix = ""
        if probe["cert_days"] is not None and probe["cert_days"] < 30:
            status, fix = "ATENÇÃO", "renove o certificado"
        add("TLS", f"{name} (porta {port})", status, detail, fix)


def audit_headers(host: str) -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, PORTAL), timeout=5) as raw:
            with ctx.wrap_socket(raw) as tls:
                tls.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                data = b""
                while b"\r\n\r\n" not in data and len(data) < 65536:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    data += chunk
    except OSError as exc:
        add("Cabeçalhos HTTP", "Leitura de cabeçalhos", "ATENÇÃO", f"falhou: {type(exc).__name__}")
        return
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1").lower()
    wanted = {
        "strict-transport-security": "HSTS",
        "content-security-policy": "CSP",
        "x-content-type-options": "nosniff",
        "x-frame-options": "X-Frame-Options",
        "referrer-policy": "Referrer-Policy",
    }
    missing = [label for key, label in wanted.items() if key not in head]
    if missing:
        add("Cabeçalhos HTTP", "Cabeçalhos de segurança", "ATENÇÃO", "faltam: " + ", ".join(missing),
            "atualize o pacote (streamlit_security.py aplica os cabeçalhos)")
    else:
        add("Cabeçalhos HTTP", "Cabeçalhos de segurança", "OK", "HSTS, CSP, nosniff, X-Frame-Options, Referrer-Policy")
    if re.search(r"(?im)^server:.*(streamlit|uvicorn|python)", head):
        add("Cabeçalhos HTTP", "Banner do servidor", "ATENÇÃO", "revela a tecnologia",
            "atualize o pacote (server_header desligado)")


def audit_files() -> None:
    env = PROJECT / ".env"
    if env.exists():
        st = env.lstat()
        ok = stat.S_ISREG(st.st_mode) and st.st_uid == st.st_uid and not (st.st_mode & 0o077)
        add("Arquivos", ".env", "OK" if ok else "ATENÇÃO", f"{mode_str(env)} dono uid={st.st_uid}",
            "chown synapse e chmod 600 .env")
    else:
        add("Arquivos", ".env", "ATENÇÃO", "não encontrado")
    key = PROJECT / "tls" / "server.key"
    if key.exists():
        st = key.lstat()
        add("Arquivos", "Chave privada TLS", "OK" if not (st.st_mode & 0o077) else "FALHA",
            mode_str(key), "chmod 600 a chave")
    world = []
    for path in PROJECT.rglob("*"):
        try:
            st = path.lstat()
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode) and st.st_mode & 0o002:
            world.append(str(path.relative_to(PROJECT)))
        if len(world) > 20:
            break
    if world:
        add("Arquivos", "Arquivos graváveis por todos", "FALHA", ", ".join(world[:20]),
            "chmod o-w nos arquivos listados")
    else:
        add("Arquivos", "Arquivos graváveis por todos", "OK", "nenhum")
    if (PROJECT / ".git").exists():
        add("Arquivos", "Repositório .git no diretório do serviço", "ATENÇÃO",
            "presente em " + str(PROJECT / ".git"), "remova .git do servidor (o pacote full não o contém)")
    else:
        add("Arquivos", "Repositório .git no diretório do serviço", "OK", "ausente")
    sys.path.insert(0, str(PROJECT))
    import log_paths  # noqa: E402
    sec_log = log_paths.log_path("security.log", os.getenv("SYNAPSE_SECURITY_LOG"))
    sec_label = str(sec_log)
    if sec_log.exists():
        st = sec_log.lstat()
        add("Arquivos", sec_label, "OK" if not (st.st_mode & 0o077) else "ATENÇÃO", mode_str(sec_log),
            f"chmod 600 {sec_label}")
    else:
        add("Arquivos", sec_label, "ATENÇÃO", "ainda não existe",
            "surge após a primeira tentativa de login inválida")
    log_dir = sec_log.parent
    if log_dir.exists():
        add("Arquivos", f"{log_dir} (logs do Synapse)", "OK", mode_str(log_dir),
            "criado pelo instalador ou pela unidade systemd (LogsDirectory)")
    try:
        lines = sum(1 for _ in open("/var/log/auth.log", encoding="utf-8", errors="ignore"))
        add("SSH", "auth.log acessível", "OK", f"{lines} linhas")
    except OSError:
        pass


def audit_ssh() -> None:
    cfg = read_text("/etc/ssh/sshd_config") + "\n" + "".join(
        read_text(str(p)) for p in Path("/etc/ssh/sshd_config.d").glob("*.conf")) if Path("/etc/ssh/sshd_config.d").exists() else read_text("/etc/ssh/sshd_config")
    def opt(name: str) -> str | None:
        vals = re.findall(rf"(?im)^\s*{name}\s+(\S+)", cfg)
        return vals[-1].lower() if vals else None
    root_login = opt("PermitRootLogin") or "prohibit-password"
    if root_login in {"yes", "prohibit-password", "without-password"}:
        add("SSH", "PermitRootLogin", "ATENÇÃO", root_login,
            "PermitRootLogin no (use sudo) e PasswordAuthentication no com chave")
    else:
        add("SSH", "PermitRootLogin", "OK", root_login)
    pw = opt("PasswordAuthentication") or "yes"
    add("SSH", "PasswordAuthentication", "OK" if pw == "no" else "ATENÇÃO", pw,
        "PasswordAuthentication no (somente chave) ou limitar a LAN no firewall")


def audit_postgres() -> None:
    hba = ""
    try:
        pg_ver = sorted(Path("/etc/postgresql").iterdir())[-1]
        hba = read_text(str(pg_ver / "main" / "pg_hba.conf"))
        conf = read_text(str(pg_ver / "main" / "postgresql.conf")) + "".join(
            read_text(str(p)) for p in Path("/etc/postgresql-common").glob("**/*.conf"))
    except (OSError, IndexError):
        conf = ""
    listen = re.findall(r"(?im)^\s*listen_addresses\s*=\s*'?([^'\n]+)'?", conf)
    if listen and any(v.strip() not in {"localhost", "127.0.0.1"} for v in listen):
        add("PostgreSQL", "listen_addresses", "ATENÇÃO", ", ".join(listen),
            "listen_addresses = 'localhost' (acesso só pelo socket local)")
    else:
        add("PostgreSQL", "listen_addresses", "OK", ", ".join(listen) or "padrão localhost")
    if hba:
        [l for l in hba.splitlines()
                  if l.strip() and not l.strip().startswith("#") and not l.split()[0] in {"local", "host", "hostssl", "hostnossl"}]
        net = [l for l in hba.splitlines() if re.search(r"\d+\.\d+\.\d+\.\d+/\d+", l) and re.search(r"\b(md5|password|trust)\s*$", l)]
        if net:
            add("PostgreSQL", "Acesso TCP na pg_hba", "ATENÇÃO", f"{len(net)} regra(s) de rede com md5/password/trust",
                "remova regras 'host ...' e use só 'local' (peer)")
        else:
            add("PostgreSQL", "Acesso TCP na pg_hba", "OK", "sem regras de rede em texto simples/truste")
    else:
        add("PostgreSQL", "pg_hba.conf", "ATENÇÃO", "não foi possível ler")
    code, out = run("sudo -n -u postgres psql -Atc \"SELECT rolname, rolsuper, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname NOT LIKE 'pg\\\\_%'\"")
    if code == 0 and out:
        supers = [l.split("|")[0] for l in out.splitlines() if l.split("|")[1:2] == ["t"] and l.split("|")[0] != "postgres"]
        if supers:
            add("PostgreSQL", "Papéis com SUPERUSER", "ATENÇÃO", ", ".join(supers),
                "ALTER ROLE <papel> NOSUPERUSER NOCREATEDB NOCREATEROLE")
        else:
            add("PostgreSQL", "Papéis com SUPERUSER", "OK", "somente postgres")
    else:
        add("PostgreSQL", "Papéis com SUPERUSER", "ATENÇÃO", "requer root/sudo para consultar")


def audit_app_config() -> None:
    env = read_text(str(PROJECT / ".env"))
    def val(name: str) -> str | None:
        m = re.search(rf"(?m)^\s*{name}\s*=\s*['\"]?([^'\"\n]*)", env)
        return m.group(1).strip() if m else None
    bind = val("SYNAPSE_STREAMLIT_BIND")
    add("Aplicação", "Bind do Streamlit", "OK" if bind == "127.0.0.1" else "ATENÇÃO", bind or "padrão 0.0.0.0",
        "atrás do nginx use SYNAPSE_STREAMLIT_BIND=127.0.0.1")
    hosts = val("SYNAPSE_ALLOWED_HOSTS")
    origin_host = ""
    m = re.search(r"(?m)^\s*SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN\s*=\s*['\"]?([^'\"\n]*)", env)
    if m:
        try:
            origin_host = (urlsplit(m.group(1).strip()).hostname or "").lower()
        except ValueError:
            origin_host = ""
    listed = [h.strip().lower() for h in (hosts or "").split(",") if h.strip()]
    hosts_ok = bool(origin_host) and (origin_host in listed or origin_host in ("localhost", "127.0.0.1", "[::1]"))
    add("Aplicação", "Hosts aceitos (anti DNS rebinding)", "OK" if (hosts_ok or not hosts) else "ATENÇÃO",
        (hosts or "derivado automaticamente da origem HTTPS") + (" + host da origem" if hosts else ""),
        "SYNAPSE_ALLOWED_HOSTS é mesclado com o host de SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN; "
        "remova a lista fixa do .env")
    key = val("APP_ENCRYPTION_KEY") or ""
    add("Aplicação", "APP_ENCRYPTION_KEY", "OK" if len(key) >= 43 else "FALHA", f"{len(key)} caracteres",
        "gere com python -c 'from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())'")
    for name, default in (("SYNAPSE_WS_MAX_CONNECTIONS_PER_IP", "6"), ("SYNAPSE_HTTP_MAX_REQUESTS_PER_IP", "600")):
        add("Aplicação", name, "OK", val(name) or f"padrão {default}")
    code, out = run(["systemctl", "is-active", "synapse-admin.service"])
    add("Aplicação", "synapse-admin.service", "OK" if out == "active" else "FALHA", out)
    code, out = run(["systemctl", "is-active", "synapse-backup-worker.service"])
    add("Aplicação", "synapse-backup-worker.service", "OK" if out == "active" else "ATENÇÃO", out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", default="127.0.0.1", help="host usado nos testes TLS/HTTP (padrão 127.0.0.1)")
    parser.add_argument("--json", help="grava o relatório completo em JSON neste caminho")
    args = parser.parse_args(argv)

    if os.geteuid() != 0:
        print("Aviso: rode como root para checar systemd, fail2ban, PostgreSQL e SSH completos.\n")
    for fn in (audit_os, audit_ports, audit_firewall, audit_fail2ban, audit_sysctl, audit_systemd,
               audit_files, audit_ssh, audit_postgres, audit_app_config):
        try:
            fn()
        except Exception as exc:  # auditoria nunca deve parar
            add("Geral", getattr(fn, "__name__", "checagem"), "ATENÇÃO", f"erro: {type(exc).__name__}")
    try:
        audit_tls(args.host)
        audit_headers(args.host)
    except Exception as exc:
        add("TLS", "checagem TLS/HTTP", "ATENÇÃO", f"erro: {type(exc).__name__}")

    counts = {"OK": 0, "ATENÇÃO": 0, "FALHA": 0}
    for r in RESULTS:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    print(f"Auditoria de segurança do Synapse Admin - {dt.datetime.now().astimezone().isoformat(timespec='seconds')}")
    print(f"Servidor: {socket.gethostname()} | {platform.platform()}")
    print(f"Resultado: {counts['OK']} OK, {counts['ATENÇÃO']} atenção, {counts['FALHA']} falha(s)\n")
    current = None
    icon = {"OK": "[OK]     ", "ATENÇÃO": "[ATENÇÃO]", "FALHA": "[FALHA]  "}
    for r in RESULTS:
        if r["categoria"] != current:
            current = r["categoria"]
            print(f"\n== {current} ==")
        print(f"{icon.get(r['status'], r['status'])} {r['item']}: {r['detalhe']}")
        if r["status"] != "OK" and r["correcao"]:
            print(f"           -> {r['correcao']}")
    if args.json:
        Path(args.json).write_text(json.dumps({"gerado_em": dt.datetime.now().isoformat(), "resultados": RESULTS},
                                              ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nJSON salvo em {args.json}")
    return 0 if counts.get("FALHA", 0) == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
