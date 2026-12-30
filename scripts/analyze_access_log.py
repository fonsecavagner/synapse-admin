#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Analisa os logs do nginx do Synapse Admin e separa visitante de ataque.

Lê, quando existirem:

* ``/var/log/nginx/synapse_access.log``   (porta 443, formato ``synapse_sec``)
* ``/var/log/nginx/synapse_access80.log`` (porta 80, formato ``combined``)
* ``/var/log/nginx/access.log`` / ``error.log`` (configurações antigas)

e classifica cada requisição por COMPORTAMENTO, sem depender de lista de IPs
(os IPs de varredura mudam o tempo todo):

====================  =========================================================
classe                o que é (e por que não é usuário)
====================  =========================================================
``probe``             pede caminho de outro produto/exploit: ``@fs`` (Vite,
                      worm React2Shell/Lilith), ``_next``, ``.git``, ``.svn``,
                      ``.env``, ``wp-*``, ``.php``, ``actuator``, ``/etc/passwd``
``tls_on_http``       TLS ClientHello (``\\x16\\x03``) enviado à porta 80:
                      scanner procurando HTTPS no lugar errado
``proxy_abuse``       ``CONNECT host:443`` ou ``GET http://outro-site``:
                      o servidor sendo usado como proxy aberto
``mglndd``            ``/MGLNDD_<ip>_<porta>``: protocolo de bot
``bad_method``        TRACE, PUT, DELETE, PROPFIND... (o Synapse usa GET/POST)
``scanner_ua``        User-Agent de varredor (zgrab, masscan, Censys, Shodan,
                      Nuclei, Palo Alto, "Python-urllib"...)
====================  =========================================================

Um IP é **malicioso** se tiver qualquer ``probe``/``tls_on_http``/
``proxy_abuse``/``mglndd``/``bad_method``. Com ``scanner_ua`` ou muitos erros
sem nenhuma página legítima (``/``, ``/_stcore/...``, páginas do painel) ele
aparece como **suspeito**. Usuários (``--trust``) aparecem como **válido** e
têm os erros de sistema listados (5xx, 403/421 em páginas legítimas).

Exemplos::

    sudo python3 scripts/analyze_access_log.py
    sudo python3 scripts/analyze_access_log.py --hours 24 --trust 201.18.143.103
    sudo python3 scripts/analyze_access_log.py --json
    # banir no fail2ban os maliciosos (mostra o comando; só executa com --yes)
    sudo python3 scripts/analyze_access_log.py --ban
    sudo python3 scripts/analyze_access_log.py --ban --yes
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

DEFAULT_LOGS = (
    "/var/log/nginx/synapse_access.log",
    "/var/log/nginx/synapse_access80.log",
    "/var/log/nginx/access.log",
    "/var/log/nginx/error.log",
)

#: Mesmos marcadores do mapa ``$synapse_probe`` do nginx (00-synapse-http.conf)
#: e da jail ``synapse-exploit``. Mantenha os três alinhados.
PROBE_RE = re.compile(
    r"(?:@fs/|@id/|@vite/|__vite|import\.meta|__next|_next/|_next\?|/proc/(?:self|mounts|cmdline|[0-9])"
    r"|/\.env|\.env\.|/\.git|/\.svn|/\.hg|wp-(?:admin|login|content|includes|json|comments|config)"
    r"|xmlrpc\.php|phpmyadmin|/actuator|cgi-bin|server-status|hnap1|boaform|/etc/passwd"
    r"|/vendor/phpunit|_lilith|React2Shell|/mu-plugins|configuration\.php|/wordpress)",
    re.I,
)
PHP_RE = re.compile(r"\.php(?:[?/\" ]|$)", re.I)
TRAVERSAL_RE = re.compile(r"(?:^|[\s/])\.\./")
TLS_RE = re.compile(r"\\x16\\x03")
CONNECT_RE = re.compile(r"^CONNECT\s")
ABS_URI_RE = re.compile(r"^(?:GET|POST|HEAD|PUT|OPTIONS)\s+https?://", re.I)
MGLNDD_RE = re.compile(r"MGLNDD_")
GOOD_METHODS = {"GET", "POST", "HEAD", "OPTIONS"}
LEGIT_PATH_RE = re.compile(r"^/(?:\?|$|_stcore/|~/\+/|static/|assets/|[a-z][a-z0-9_-]*(?:[/?]|$))")
SCANNER_UA_RE = re.compile(
    r"zgrab|masscan|nmap|nuclei|censys|shodan|zmap|palo alto|expanse|binaryedge|internet-measurement"
    r"|python-urllib|python-requests|python-httpx|libwww|curl/|wget/|go-http-client/2\.0|netsparker|nikto|sqlmap"
    r"|httpx|aiohttp|okhttp|java/|scrapy|gozilla|winhttp|axios/|node-fetch|undici|gobuster|dirbuster|ffuf",
    re.I,
)
#: Buscadores legítimos (aparecem em qualquer site público) não são varredores.
#: Vários scanners se disfarçam de "Mozilla/5.0 ... Chrome/153" (versão que ainda
#: não existe), então o prefixo Mozilla NÃO isenta um UA suspeito.
BOT_OK_RE = re.compile(r"googlebot|bingbot|duckduckbot|slurp|applebot|baiduspider|yandex", re.I)

SEC_RE = re.compile(
    r'^(?P<ip>[0-9A-Fa-f:.]+) - \[(?P<ts>[^\]]+)\] "(?P<req>[^"]*)" status=(?P<status>\d{3})\b'
    r'.*?(?:"(?P<ua>[^"]*)"\s*)?$'
)
COMBINED_RE = re.compile(
    r'^(?P<ip>[0-9A-Fa-f:.]+) - \S+ \[(?P<ts>[^\]]+)\] "(?P<req>[^"]*)" (?P<status>\d{3}) \S+(?: "(?P<ref>[^"]*)")?(?: "(?P<ua>[^"]*)")?'
)
ERROR_RE = re.compile(r"^(?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[(?P<level>\w+)\] .*?(?:client: (?P<ip>[0-9A-Fa-f:.]+))?")

MALICIOUS = ("probe", "tls_on_http", "proxy_abuse", "mglndd", "bad_method")
SUSPICIOUS = ("scanner_ua",)
JAIL_FOR = {"probe": "synapse-exploit", "tls_on_http": "synapse-scan", "mglndd": "synapse-scan",
            "proxy_abuse": "synapse-scan", "bad_method": "synapse-scan"}


@dataclass
class Entry:
    classes: set[str]
    status: int
    ts: datetime | None


@dataclass
class IpStats:
    ip: str
    total: int = 0
    classes: Counter = field(default_factory=Counter)
    statuses: Counter = field(default_factory=Counter)
    errors: list[str] = field(default_factory=list)
    samples: list[str] = field(default_factory=list)
    uas: Counter = field(default_factory=Counter)
    first: datetime | None = None
    last: datetime | None = None
    legit: int = 0

    def add_class(self, name: str) -> None:
        self.classes[name] += 1


def parse_ts(text: str) -> datetime | None:
    text = text.strip()
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y %H:%M:%S %z"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None


def classify(req: str, ua: str) -> set[str]:
    found: set[str] = set()
    if TLS_RE.search(req):
        found.add("tls_on_http")
    if MGLNDD_RE.search(req):
        found.add("mglndd")
    if CONNECT_RE.search(req):
        found.add("proxy_abuse")
    if ABS_URI_RE.search(req):
        found.add("proxy_abuse")
    if PROBE_RE.search(req) or PHP_RE.search(req) or TRAVERSAL_RE.search(req):
        found.add("probe")
    method = req.split(" ", 1)[0].upper() if req else ""
    if method and method not in GOOD_METHODS and not TLS_RE.search(req) and not MGLNDD_RE.search(req):
        found.add("bad_method")
    if ua and SCANNER_UA_RE.search(ua) and not BOT_OK_RE.search(ua):
        found.add("scanner_ua")
    return found


def parse_file(path: Path, stats: dict[str, IpStats], errors: Counter, since: datetime | None) -> int:
    n = 0
    try:
        fh = path.open("r", encoding="utf-8", errors="replace")
    except OSError:
        return 0
    with fh:
        for raw in fh:
            line = raw.rstrip("\n")
            m = SEC_RE.match(line) or COMBINED_RE.match(line)
            if not m:
                em = ERROR_RE.match(line)
                if em:
                    errors[em.group("level")] += 1
                    ip = em.group("ip")
                    if ip:
                        st = stats.setdefault(ip, IpStats(ip=ip))
                        st.total += 1
                        st.errors.append(line[:200])
                continue
            ts = parse_ts(m.group("ts"))
            if since and ts and ts < since:
                continue
            ip = m.group("ip")
            st = stats.setdefault(ip, IpStats(ip=ip))
            req = m.group("req")
            ua = m.group("ua") or ""
            status = int(m.group("status"))
            classes = classify(req, ua)
            n += 1
            st.total += 1
            st.statuses[status] += 1
            for c in classes:
                st.add_class(c)
            if ua:
                st.uas[ua[:80]] += 1
            if req and len(st.samples) < 5:
                st.samples.append(req[:160])
            if ts:
                st.first = ts if st.first is None or ts < st.first else st.first
                st.last = ts if st.last is None or ts > st.last else st.last
            if not classes:
                target = req.split(" ", 1)[1] if " " in req else req
                if LEGIT_PATH_RE.match(target or "/"):
                    st.legit += 1
            if status >= 500 or (status in (403, 421) and not classes):
                st.errors.append(f"{status} {req[:150]}")
    return n


def verdict(st: IpStats, trusted: bool) -> str:
    if trusted:
        return "válido"
    if any(st.classes.get(c) for c in MALICIOUS):
        return "malicioso"
    if any(st.classes.get(c) for c in SUSPICIOUS) or (st.total >= 20 and st.legit == 0):
        return "suspeito"
    return "normal"


def fmt_dt(dt: datetime | None) -> str:
    return dt.strftime("%d/%m %H:%M") if dt else "-"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Analisa os logs de acesso do nginx do Synapse Admin.")
    ap.add_argument("logs", nargs="*", help="arquivos de log (padrão: os do Synapse Admin)")
    ap.add_argument("--hours", type=float, default=0, help="considerar só as últimas N horas")
    ap.add_argument("--trust", action="append", default=[], metavar="IP",
                    help="IP de conexão válida (ex.: o seu): mostra os erros de sistema dele")
    ap.add_argument("--json", action="store_true", help="saída JSON")
    ap.add_argument("--ban", action="store_true", help="banir os IPs maliciosos no fail2ban")
    ap.add_argument("--yes", action="store_true", help="com --ban, executa de fato")
    ap.add_argument("--min-malicious", type=int, default=1,
                    help="mínimo de ocorrências de ataque para banir (padrão 1)")
    args = ap.parse_args(argv)

    paths = [Path(p) for p in (args.logs or DEFAULT_LOGS)]
    present = [p for p in paths if p.is_file()]
    if not present:
        print("Nenhum log encontrado: " + ", ".join(map(str, paths)), file=sys.stderr)
        return 1
    since = None
    if args.hours > 0:
        since = datetime.now(timezone.utc) - timedelta(hours=args.hours)

    stats: dict[str, IpStats] = {}
    nginx_errors: Counter = Counter()
    lines = {str(p): parse_file(p, stats, nginx_errors, since) for p in present}

    trusted = set(args.trust)
    rows = []
    for st in stats.values():
        v = verdict(st, st.ip in trusted)
        rows.append({
            "ip": st.ip, "verdict": v, "total": st.total, "legit": st.legit,
            "classes": dict(st.classes), "statuses": {str(k): n for k, n in sorted(st.statuses.items())},
            "first": fmt_dt(st.first), "last": fmt_dt(st.last),
            "ua": st.uas.most_common(1)[0][0] if st.uas else "",
            "samples": st.samples, "errors": st.errors[:20],
        })
    order = {"malicioso": 0, "suspeito": 1, "válido": 2, "normal": 3}
    rows.sort(key=lambda r: (order[r["verdict"]], -r["total"]))

    if args.json:
        json.dump({"logs": lines, "nginx_errors": dict(nginx_errors), "ips": rows}, sys.stdout,
                  ensure_ascii=False, indent=2)
        print()
    else:
        for name, n in lines.items():
            print(f"{name}: {n} linhas de acesso")
        if nginx_errors:
            print("Erros no nginx error.log: " + ", ".join(f"{k}={v}" for k, v in nginx_errors.items()))
        print()
        print(f"{'IP':22} {'Situação':10} {'Req':>5} {'Legít':>6} {'1a':>9} {'últ':>9}  classes / exemplos")
        for r in rows:
            cls = ",".join(f"{k}={v}" for k, v in sorted(r["classes"].items())) or "-"
            sample = r["samples"][0][:60] if r["samples"] else ""
            print(f"{r['ip'][:22]:22} {r['verdict']:10} {r['total']:>5} {r['legit']:>6} {r['first']:>9} {r['last']:>9}  {cls} {sample}")
        for r in rows:
            if r["verdict"] == "válido" and r["errors"]:
                print(f"\nErros de sistema para {r['ip']} (conexão válida):")
                for e in r["errors"][:20]:
                    print(f"  {e}")

    malicious = [r for r in rows if r["verdict"] == "malicioso"
                 and sum(v for k, v in r["classes"].items() if k in MALICIOUS) >= args.min_malicious]
    if malicious and not args.json:
        print("\nSugestão de ban (fail2ban):")
        for r in malicious:
            jail = next((JAIL_FOR[c] for c in MALICIOUS if c in r["classes"]), "synapse-exploit")
            print(f"  sudo fail2ban-client set {jail} banip {r['ip']}")

    if args.ban and malicious:
        f2b = shutil.which("fail2ban-client")
        if not f2b:
            print("fail2ban-client não encontrado.", file=sys.stderr)
            return 1
        for r in malicious:
            jail = next((JAIL_FOR[c] for c in MALICIOUS if c in r["classes"]), "synapse-exploit")
            cmd = [f2b, "set", jail, "banip", r["ip"]]
            if not args.yes:
                print("[dry-run] " + " ".join(cmd))
                continue
            res = subprocess.run(cmd, capture_output=True, text=True)
            print(("ok   " if res.returncode == 0 else "falha") + f" {jail} {r['ip']} {res.stdout.strip()}{res.stderr.strip()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
