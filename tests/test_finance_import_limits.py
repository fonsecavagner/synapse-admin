# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import pytest

from finance_integrations import MAX_OFX_TRANSACTIONS, parse_ofx


def _ofx(count: int, *, duplicate_first: bool = False) -> bytes:
    blocks = []
    for index in range(count):
        fitid = "id-0" if duplicate_first and index == count - 1 else f"id-{index}"
        blocks.append(
            "<STMTTRN><TRNTYPE>DEBIT</TRNTYPE><DTPOSTED>20261201</DTPOSTED>"
            f"<TRNAMT>-12.34</TRNAMT><FITID>{fitid}</FITID><NAME>Compra {index}</NAME></STMTTRN>"
        )
    return ("<OFX><BANKTRANLIST>" + "".join(blocks) + "</BANKTRANLIST></OFX>").encode()


def test_parse_ofx_rejects_one_transaction_over_limit():
    with pytest.raises(ValueError, match="excede o limite de 50,000"):
        parse_ofx(_ofx(MAX_OFX_TRANSACTIONS + 1))


def test_parse_ofx_accepts_exactly_transaction_limit():
    result = parse_ofx(_ofx(MAX_OFX_TRANSACTIONS))

    assert result["count"] == MAX_OFX_TRANSACTIONS
    assert len(result["transactions"]) == MAX_OFX_TRANSACTIONS
    assert result["transactions"][0]["fitid"] == "id-0"


def test_parse_ofx_valid_batch_preserves_fields_and_deduplicates():
    result = parse_ofx(_ofx(3, duplicate_first=True))

    assert result["count"] == 2
    assert [item["fitid"] for item in result["transactions"]] == ["id-0", "id-1"]
    assert result["transactions"][0]["amount"] == -12.34
    assert result["transactions"][0]["entry_type"] == "saida"
    assert result["transactions"][0]["date"] == "2026-12-01"
