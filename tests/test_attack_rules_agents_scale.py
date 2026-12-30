"""Regras por comportamento (1.6.43), analisador de logs e dimensionamento."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
F2B = ROOT / "deploy" / "fail2ban"
sys.path.insert(0, str(ROOT / "scripts"))
import analyze_access_log as aal  # noqa: E402

SEC = '10.0.0.2 - [29/Dec/2026 21:51:44 +0000] "{req}" status={st} body_bytes=1 req_time=0.001 "Mozilla/5.0 Firefox/153.0"'
COMB = '10.0.0.2 - - [29/Dec/2026:21:51:44 -0300] "{req}" {st} 1 "-" "{ua}"'
LEGIT = SEC.format(req="GET /chamados?id=3 HTTP/2.0", st=200)


def _fail2ban_regex():
    return shutil.which("fail2ban-regex")


def _f2b_match(tmp_path, filter_name, lines):
    rx = _fail2ban_regex()
    if not rx:
        pytest.skip("fail2ban-regex não instalado")
    log = tmp_path / f"{filter_name}.log"
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    r = subprocess.run([rx, str(log), str(F2B / "filter.d" / f"{filter_name}.conf")],
                       capture_output=True, text=True)
    m = re.search(r"(\d+) matched, (\d+) missed", r.stdout)
    assert m, r.stdout[-1000:]
    return int(m.group(1)), int(m.group(2))


# ------------------------------------------------------------ nginx
def test_http_conf_map_uses_regex_and_bucket():
    http = (ROOT / "deploy" / "nginx" / "synapse-http.conf").read_text(encoding="utf-8")
    assert http.index("map_hash_bucket_size 512;") < http.index("map $http_upgrade")
    assert "map $request_uri $synapse_probe" in http
    # aspas viram parte da regex no map do nginx 1.24: a expressão não pode tê-las
    rx_line = next(l for l in http.splitlines() if l.strip().startswith("~*"))
    assert '"' not in rx_line.split(" 1;")[0].replace("~*", "")


def test_port80_logs_and_keeps_acme():
    conf = (ROOT / "deploy" / "nginx" / "synapse-admin.conf").read_text(encoding="utf-8")
    s80 = conf[conf.index("listen 80 default_server"):]
    s80 = s80[: s80.index("\nserver {")]
    assert "synapse_access80.log synapse_sec" in s80
    assert "if ($synapse_probe)" in s80
    assert "location ^~ /.well-known/acme-challenge/" in s80
    # "return 308" fora de location roda antes das locations e mataria o ACME
    assert not re.search(r"^\s{4}return 308", s80, flags=re.M)
    assert "location / {\n        return 308" in s80


def test_agents_have_own_limits_and_keepalive():
    conf = (ROOT / "deploy" / "nginx" / "synapse-admin.conf").read_text(encoding="utf-8")
    agent = conf[conf.index("location /api/agent/"):]
    agent = agent[: agent.index("# END synapse-agent-proxy")]
    assert "upstream synapse_agent_api" in conf
    assert 'proxy_set_header Connection        ""' in agent
    assert "limit_req  zone=synapse_agent" in agent and "limit_conn synapse_agent_conn" in agent
    assert "# synapse-tune:agent_capacity 600" in conf
    # o limite do navegador (30 conexões) não pode valer para os agentes
    server_block = conf[conf.index("listen 443 ssl http2;"): conf.index("# ---- Gateway")]
    assert "limit_conn synapse_conn 30" not in server_block
    # estáticos (/static/js/...) têm teto próprio, senão o painel quebra no 1o carregamento
    static = conf[conf.index("location ^~ /static/"):]
    static = static[: static.index("location / {")]
    assert "limit_conn synapse_conn 96" in static and "limit_conn_status 429" in static
    assert "limit_req_status  429" in static
    # Connection agora é definido por location
    assert "proxy_set_header Connection        $connection_upgrade" not in (
        ROOT / "deploy" / "nginx" / "synapse-proxy.conf").read_text(encoding="utf-8")


# ------------------------------------------------------------ fail2ban
def test_exploit_filter_port80_and_port443(tmp_path):
    lines = [
        COMB.format(req="GET /.git/config HTTP/1.1", st=400, ua="python-urllib/3.10"),
        COMB.format(req="GET /.svn/format HTTP/1.1", st=400, ua="-"),
        COMB.format(req="GET /wordpress/ HTTP/1.1", st=308, ua="-"),
        COMB.format(req="GET /actuator/health HTTP/1.1", st=308, ua="zgrab/0.x"),
        SEC.format(req="GET /portal/@id/__vite-browser-external:`);}};import.meta HTTP/1.1", st=200),
        COMB.format(req="GET /chamados?id=3 HTTP/1.1", st=308, ua="Mozilla/5.0"),
        LEGIT,
    ]
    assert _f2b_match(tmp_path, "synapse-exploit", lines) == (5, 2)


def test_scan_filter_tls_mglndd_connect(tmp_path):
    tls = COMB.format(req=r"\x16\x03\x01\x00\xE6\x01\x00\x00\xE2\x03\x03\x17\xAB", st=400, ua="-")
    lines = [
        tls,
        COMB.format(req="MGLNDD_147.224.247.195_80", st=400, ua="-"),
        COMB.format(req="CONNECT ip.ifconfig.dpdns.org:443 HTTP/1.1", st=400, ua="-"),
        COMB.format(req="GET http://outro.example/ HTTP/1.1", st=400, ua="-"),
        COMB.format(req="GET /chamados HTTP/1.1", st=308, ua="Mozilla/5.0"),
        SEC.format(req="GET /_stcore/host-config HTTP/2.0", st=200),
        LEGIT,
    ]
    assert _f2b_match(tmp_path, "synapse-scan", lines) == (4, 3)


def test_nginx_filter_counts_421_and_444(tmp_path):
    lines = [
        SEC.format(req="GET / HTTP/2.0", st=421),
        SEC.format(req="GET /.env HTTP/1.1", st=444),
        LEGIT,
    ]
    assert _f2b_match(tmp_path, "synapse-nginx", lines) == (2, 1)


def test_jails_read_both_logs_and_are_behavior_based():
    jail = (F2B / "jail.d" / "synapse.local").read_text(encoding="utf-8")
    for section in ("synapse-exploit", "synapse-scan", "synapse-nginx"):
        body = jail.split(f"[{section}]")[1].split("\n[")[0]
        assert "synapse_access80.log" in body, section
    scan = jail.split("[synapse-scan]")[1]
    assert "bantime   = 1w" in scan and "banaction = iptables-allports" in scan
    # regra por comportamento: nada de IP fixo nas jails
    assert not re.search(r"^\s*\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\s*$", jail, flags=re.M)


def test_installer_creates_continued_logpaths():
    src = (ROOT / "scripts" / "install_protection.sh").read_text(encoding="utf-8")
    fn = src[src.index("ensure_jail_logs() {"):]
    fn = fn[: fn.index("\n}\n")]
    # linha de continuação (indentada) entra no mesmo logpath
    assert "entries" in fn and "logpath[[:space:]]*=" in fn
    assert "^[[:space:]]+[^[:space:]#=" in fn
    jail = (F2B / "jail.d" / "synapse.local").read_text(encoding="utf-8")
    paths = [l for l in jail.splitlines() if not l.lstrip().startswith("#")]
    assert sum(1 for l in paths if "/var/log/nginx/synapse_access80.log" in l) == 3  # nginx, exploit e scan


# ------------------------------------------------------------ analisador
ATTACK_LOG = "\n".join([
    SEC.format(req="GET /@fs/proc/self/environ HTTP/1.1", st=200),
    COMB.format(req=r"\x16\x03\x01\x02\x00", st=400, ua="-"),
    COMB.format(req="MGLNDD_1.2.3.4_80", st=400, ua="-"),
    COMB.format(req="CONNECT x.example:443 HTTP/1.1", st=400, ua="-"),
    COMB.format(req="GET /.git/HEAD HTTP/1.1", st=400, ua="python-urllib/3.10"),
    COMB.format(req="GET / HTTP/1.1", st=308, ua="Mozilla/5.0 zgrab/0.x"),
    SEC.format(req="GET /_stcore/health HTTP/2.0", st=403),
    LEGIT,
    '201.18.143.103 - [29/Dec/2026:21:51:44 -0300] "GET /_stcore/health HTTP/2.0" status=403 body_bytes=107 req_time=0.000 "Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0"',
    '203.0.113.7 - [29/Dec/2026:21:51:44 -0300] "GET /clientes HTTP/2.0" status=200 body_bytes=107 req_time=0.000 "Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0"',
]) + "\n"


def test_analyzer_classifies_by_behavior(tmp_path, capsys):
    log = tmp_path / "synapse_access80.log"
    log.write_text(ATTACK_LOG, encoding="utf-8")
    rc = aal.main([str(log), "--trust", "201.18.143.103", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    by_ip = {r["ip"]: r for r in data["ips"]}
    assert by_ip["10.0.0.2"]["verdict"] == "malicioso"
    assert set(by_ip["10.0.0.2"]["classes"]) >= {"probe", "tls_on_http", "mglndd", "proxy_abuse"}
    assert by_ip["201.18.143.103"]["verdict"] == "válido"
    assert any("403" in e for e in by_ip["201.18.143.103"]["errors"])
    assert by_ip["203.0.113.7"]["verdict"] == "normal"
    assert by_ip["203.0.113.7"]["errors"] == []


def test_analyzer_suggests_fail2ban_jail(tmp_path, capsys):
    log = tmp_path / "synapse_access.log"
    log.write_text(ATTACK_LOG, encoding="utf-8")
    aal.main([str(log), "--hours", "100000"])
    out = capsys.readouterr().out
    assert "fail2ban-client set synapse-exploit banip 10.0.0.2" in out
    aal.main([str(log), "--ban", "--hours", "100000"])
    out = capsys.readouterr().out
    assert "fail2ban-client set synapse-exploit banip 10.0.0.2" in out
    assert "falha" not in out


def test_analyzer_ignores_search_bots():
    assert aal.classify("GET / HTTP/1.1", "DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)") == set()
    assert "scanner_ua" in aal.classify("GET / HTTP/1.1", "Mozilla/5.0 zgrab/0.x")
    assert aal.classify("GET /_stcore/host-config HTTP/2.0", "Mozilla/5.0 (X11) Gecko/20100101 Firefox/153.0") == set()


# ------------------------------------------------------------ dimensionamento
PROFILES = {
    "600": (40, 600, 300, 256),
    "800": (50, 800, 400, 512),
    "1000": (60, 1000, 500, 512),
    "1200": (70, 1200, 600, 768),
    "2000": (120, 2000, 1000, 1024),
    "2000+": (150, 2500, 1500, 1536),
}


def test_tune_script_profiles_monotonic(tmp_path):
    script = (ROOT / "scripts" / "tune_for_agents.sh").read_text(encoding="utf-8")
    subprocess.run(["bash", "-n", str(ROOT / "scripts" / "tune_for_agents.sh")], check=True)
    last = (0, 0, 0, 0, 0)
    for prof, (rps, burst, conn, upmax) in PROFILES.items():
        r = subprocess.run(["bash", "-c",
                            f"source <(sed -n '/^profile_values() {{/,/^}}/p' {ROOT}/scripts/tune_for_agents.sh); profile_values '{prof}'; "
                            "echo $RPS $BURST $CONN $UPMAX $APIW $APICONN $PGMAX"],
                           capture_output=True, text=True, check=True)
        v = tuple(int(x) for x in r.stdout.split())
        assert v[:4] == (rps, burst, conn, upmax), (prof, v)
        assert all(a >= b for a, b in zip(v, last)), prof
        last = v
    assert "--yes-db" in script and "zz-synapse-agents.conf" in script
    assert "SYNAPSE_AGENT_API_WORKERS" in script and "zone=synapse_agent burst=" in script


def test_tune_script_dry_run(tmp_path):
    r = subprocess.run(["bash", str(ROOT / "scripts" / "tune_for_agents.sh"), "2000", "--dry-run"],
                       capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "PROJECT_DIR": str(ROOT)})
    assert r.returncode == 0, r.stdout + r.stderr
    assert "dry-run" in r.stdout and "2000" in r.stdout


def test_agent_api_health_endpoint():
    src = (ROOT / "agent_api.py").read_text(encoding="utf-8")
    assert 'parsed.path == "/api/agent/v1/health"' in src
    assert '"free_slots"' in src
