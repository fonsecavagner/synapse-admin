# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_gateway_launches_do_not_put_database_url_in_argv():
    launcher = (ROOT / "run_https.sh").read_text()
    gateway = (ROOT / "session_cookie_gateway.py").read_text()
    invocations = [line for line in launcher.splitlines() if "session_cookie_gateway.py" in line]
    assert len(invocations) == 2
    assert all("--database" not in line for line in invocations)
    assert all("DATABASE_URL" not in line for line in invocations)
    assert 'parser.add_argument("--database", default=os.getenv("DATABASE_URL", default_database_target()))' in gateway
