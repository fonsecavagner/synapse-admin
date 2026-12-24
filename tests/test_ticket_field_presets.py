import re

from ticket_classification import classification_fields, classification_levels, classification_options, pending_child_fields
from ticket_field_presets import (
    FALLBACK_OPTION,
    INDEPENDENT_FIELDS,
    ROOT_FIELD,
    import_ticket_field_preset,
    preset_definition,
    preset_summary,
)


class FakeCursor:
    def __init__(self, conn, sql, params):
        self.conn = conn
        self.sql = " ".join(sql.split())
        self.params = tuple(params)
        self._row = None

    def fetchone(self):
        return self._row

    def _find(self, table, where_sql, params):
        conditions = [part.strip() for part in where_sql.split(" AND ")]
        remaining = list(params)
        for row in sorted(self.conn.tables[table], key=lambda r: r["id"]):
            ok = True
            remaining = list(params)
            for cond in conditions:
                match = re.match(r"(\w+) IS NULL$", cond)
                if match:
                    if row.get(match.group(1)) is not None:
                        ok = False
                        break
                    continue
                match = re.match(r"(\w+)=%s$", cond)
                if not match:
                    raise AssertionError(f"condição não suportada: {cond}")
                if row.get(match.group(1)) != remaining.pop(0):
                    ok = False
                    break
            if ok:
                return row
        return None

    def execute(self, sql, params=()):
        self.sql = " ".join(sql.split())
        self.params = tuple(params)
        self._row = None
        self.conn.ddl.append(self.sql)
        if self.sql.startswith("CREATE UNIQUE INDEX IF NOT EXISTS uq_ticket_custom_options_field_label_parent") or self.sql.startswith("ALTER TABLE ticket_custom_field_options DROP CONSTRAINT IF EXISTS ticket_custom_field_options_field_id_label_key"):
            return self
        if self.sql.startswith("SELECT id FROM ticket_custom_fields WHERE"):
            where = self.sql[len("SELECT id FROM ticket_custom_fields WHERE "): -len(" ORDER BY id LIMIT 1")]
            row = self._find("ticket_custom_fields", where, self.params)
            self._row = (row["id"],) if row else None
        elif self.sql.startswith("SELECT id FROM ticket_custom_field_options WHERE"):
            where = self.sql[len("SELECT id FROM ticket_custom_field_options WHERE "): -len(" ORDER BY id LIMIT 1")]
            row = self._find("ticket_custom_field_options", where, self.params)
            self._row = (row["id"],) if row else None
        elif self.sql.startswith("INSERT INTO ticket_custom_fields"):
            new_id = max([r["id"] for r in self.conn.tables["ticket_custom_fields"]] + [0]) + 1
            self.conn.tables["ticket_custom_fields"].append({"id": new_id, "name": self.params[0], "parent_field_id": self.params[1]})
            self._row = (new_id,)
        elif self.sql.startswith("INSERT INTO ticket_custom_field_options"):
            new_id = max([r["id"] for r in self.conn.tables["ticket_custom_field_options"]] + [0]) + 1
            self.conn.tables["ticket_custom_field_options"].append(
                {"id": new_id, "field_id": self.params[0], "label": self.params[1], "parent_option_id": self.params[2]}
            )
            self._row = (new_id,)
        else:
            raise AssertionError(f"SQL inesperado: {self.sql}")
        return self


class FakeConn:
    def __init__(self, fields=None, options=None):
        self.tables = {"ticket_custom_fields": list(fields or []), "ticket_custom_field_options": list(options or [])}
        self.ddl: list[str] = []

    def execute(self, sql, params=()):
        return FakeCursor(self, sql, params).execute(sql, params)


def test_definition_has_four_levels_and_fallback_option():
    definition = preset_definition()
    fields = {item["key"]: item for item in definition["fields"]}
    assert fields["root"]["parent_key"] is None
    assert fields["system"]["parent_key"] == "root"
    assert fields["component"]["parent_key"] == "system"
    assert fields["event"]["parent_key"] == "component"
    root_options = [o for o in definition["options"] if o["field_key"] == "root"]
    assert {o["label"] for o in root_options} == {"TI", "Comercial", "Financeiro", "Administrativo"}
    keys = [o["key"] for o in definition["options"]]
    assert len(keys) == len(set(keys))
    component_keys = {o["key"] for o in definition["options"] if o["field_key"] == "component"}
    outro_parents = {o["parent_option_key"] for o in definition["options"] if o["field_key"] == "event" and o["label"] == FALLBACK_OPTION}
    assert component_keys == outro_parents


def test_definition_has_no_duplicate_labels_under_same_parent():
    seen = set()
    for option in preset_definition()["options"]:
        key = (option["field_key"], option["label"], option["parent_option_key"])
        assert key not in seen
        seen.add(key)


def test_every_parent_option_key_exists_in_parent_field():
    definition = preset_definition()
    parent_of_field = {item["key"]: item["parent_key"] for item in definition["fields"]}
    by_key = {o["key"]: o for o in definition["options"]}
    for option in definition["options"]:
        parent_key = option["parent_option_key"]
        if not parent_key:
            continue
        assert parent_key in by_key, option
        assert by_key[parent_key]["field_key"] == parent_of_field[option["field_key"]]


def test_import_creates_everything_then_is_idempotent():
    conn = FakeConn()
    summary = preset_summary()
    first = import_ticket_field_preset(conn)
    assert first == {"fields_created": summary["fields"], "fields_reused": 0, "options_created": summary["options"], "options_reused": 0}
    second = import_ticket_field_preset(conn)
    assert second == {"fields_created": 0, "fields_reused": summary["fields"], "options_created": 0, "options_reused": summary["options"]}


def test_import_reuses_existing_root_field_and_adds_missing_options():
    root = {"id": 7, "name": ROOT_FIELD, "parent_field_id": None}
    existing_option = {"id": 30, "field_id": 7, "label": "TI", "parent_option_id": None}
    conn = FakeConn(fields=[root], options=[existing_option])
    result = import_ticket_field_preset(conn)
    assert result["fields_reused"] == 1
    assert result["options_reused"] == 1
    ti_rows = [o for o in conn.tables["ticket_custom_field_options"] if o["field_id"] == 7]
    assert len(ti_rows) == 4


def test_import_without_independent_fields():
    definition = preset_definition()
    keep = {item["key"] for item in definition["fields"] if not item["key"].startswith("independent-")}
    filtered = {"fields": [f for f in definition["fields"] if f["key"] in keep], "options": [o for o in definition["options"] if o["field_key"] in keep]}
    conn = FakeConn()
    result = import_ticket_field_preset(conn, filtered)
    assert result["fields_created"] == 4
    names = [row["name"] for row in conn.tables["ticket_custom_fields"]]
    assert INDEPENDENT_FIELDS[0][0] not in names


def test_imported_structure_is_usable_by_classification():
    conn = FakeConn()
    import_ticket_field_preset(conn)
    fields = conn.tables["ticket_custom_fields"]
    options = conn.tables["ticket_custom_field_options"]
    norm_fields = classification_fields([{**row, "sort_order": 0, "required": False, "enabled": True} for row in fields])
    norm_options = classification_options([{**row, "value": "", "sort_order": 0, "enabled": True} for row in options])
    root_id = next(row["id"] for row in fields if row["name"] == ROOT_FIELD)
    root_ti = next(o for o in options if o["field_id"] == root_id and o["label"] == "TI")
    system_field = next(f for f in fields if f["parent_field_id"] == root_id)
    pending = pending_child_fields(norm_fields, norm_options, {root_id: root_ti["id"]})
    assert not any(item["child"] == system_field["id"] for item in pending)
    monitoring = next(o for o in options if o["field_id"] == system_field["id"] and o["label"] == "Monitoração Synapse")
    levels = classification_levels(norm_fields, norm_options, {root_id: root_ti["id"], system_field["id"]: monitoring["id"]})
    flat_levels = [level for branch in levels for level in branch]
    component_level = next(level for level in flat_levels if level["id"] == next(f["id"] for f in fields if f["name"] == "Componente"))
    assert {"Agente Synapse", "Coletas SNMP"} <= {opt["label"] for opt in component_level["options"]}
    assert pending_child_fields(norm_fields, norm_options, {root_id: root_ti["id"], system_field["id"]: monitoring["id"]}) == []


def test_summary_counts_match_structure():
    summary = preset_summary()
    assert summary["roots"] == 4
    assert summary["systems"] == 9 + 3 + 2 + 2
    assert summary["fields"] == 4 + len(INDEPENDENT_FIELDS)


def test_import_upgrades_old_label_uniqueness_before_inserting():
    conn = FakeConn()
    import_ticket_field_preset(conn)
    assert conn.ddl[:2] == [
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_ticket_custom_options_field_label_parent ON ticket_custom_field_options(field_id,label,parent_option_id)",
        "ALTER TABLE ticket_custom_field_options DROP CONSTRAINT IF EXISTS ticket_custom_field_options_field_id_label_key",
    ]
