# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Gravações em lote (1.6.33).

Substitui laços ``for row in rows: conn.execute(...)`` por um único
``cursor.executemany`` (psycopg3), reduzindo idas ao banco em ingestão de
telemetria, SCA e classificação de chamados."""
from __future__ import annotations

from typing import Any
from collections.abc import Iterable

DEFAULT_CHUNK = 1000


def executemany(conn: Any, sql: str, rows: Iterable[tuple[Any, ...]], chunk: int = DEFAULT_CHUNK) -> int:
    """Executa ``sql`` para cada tupla de ``rows`` e devolve a quantidade gravada.

    ``conn`` pode ser uma conexão psycopg ou um cursor (usa o próprio cursor
    quando já for um). Lotes maiores são fatiados em blocos de ``chunk`` para
    limitar a memória do driver."""
    batch = list(rows)
    if not batch:
        return 0
    size = max(1, int(chunk or DEFAULT_CHUNK))
    if hasattr(conn, "cursor"):
        with conn.cursor() as cur:
            for start in range(0, len(batch), size):
                cur.executemany(sql, batch[start:start + size])
    else:  # já é cursor
        for start in range(0, len(batch), size):
            conn.executemany(sql, batch[start:start + size])
    return len(batch)
