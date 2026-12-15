import base64
import hashlib
import json
import os
import platform
import sqlite3
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import agent_api
from telemetry import (
    BUILTIN_MIB_TEMPLATES,
    configure_machine_monitoring,
    create_client_dashboard,
    delete_client_dashboard,
    derive_session_key,
    encrypt_snmp_targets,
    enroll_agent,
    ensure_monitoring_schema,
    evaluate_telemetry_health,
    ingest_encrypted_telemetry,
    list_client_dashboards,
    list_mib_profiles,
    list_snmp_collector_agents,
    normalize_dashboard_layout,
    open_telemetry_db,
    parse_mib_file,
    provision_agent_registration,
    reissue_agent_enrollment,
    resolve_effective_collector_snmp_targets,
    resolve_snmp_targets_with_mibs,
    revoke_agent_keys,
    update_agent_policy,
    update_client_dashboard,
    upsert_mib_profile,
    validate_background_image,
)
from monitoring_ui import _build_widget_render_data
from monitoring_notifications import (
    dispatch_monitoring_alerts,
    load_monitoring_alert_config,
    save_monitoring_alert_config,
)


def _create_base_schema(conn: sqlite3.Connection) -> tuple[int, int]:
    conn.execute("CREATE TABLE clients (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, company TEXT DEFAULT '')")
    conn.execute(
        "CREATE TABLE machines (id INTEGER PRIMARY KEY AUTOINCREMENT, client_id INTEGER NOT NULL, client_machine_number INTEGER NOT NULL, name TEXT NOT NULL, ip_address TEXT DEFAULT '')"
    )
    c_id = conn.execute("INSERT INTO clients(name, company) VALUES ('Contato', 'Cliente Monitorado')").lastrowid
    m_id = conn.execute(
        "INSERT INTO machines(client_id, client_machine_number, name) VALUES (?, 1, 'SRV-APP-01')", (c_id,)
    ).lastrowid
    ensure_monitoring_schema(conn)
    conn.commit()
    return int(c_id), int(m_id)


def _seal_python_envelope(agent_uuid: str, key_gen: int, seq: int, ts: int, session_key: bytes, ed_priv: Ed25519PrivateKey, payload: dict) -> dict:
    nonce = os.urandom(12)
    aad = f"{agent_uuid}|{key_gen}|{seq}|{ts}".encode("utf-8")
    ct = AESGCM(session_key).encrypt(nonce, json.dumps(payload).encode("utf-8"), aad)
    nonce_b64 = base64.b64encode(nonce).decode("ascii")
    ct_b64 = base64.b64encode(ct).decode("ascii")
    sig = ed_priv.sign(f"{agent_uuid}|{key_gen}|{seq}|{ts}|{nonce_b64}|{ct_b64}".encode("utf-8"))
    return {
        "agent_uuid": agent_uuid,
        "key_generation": key_gen,
        "seq": seq,
        "timestamp": ts,
        "nonce": nonce_b64,
        "ciphertext": ct_b64,
        "signature": base64.b64encode(sig).decode("ascii"),
    }


class MonitoringProtocolAndMIBTests(unittest.TestCase):
    def test_agent_api_rejects_non_loopback_bind_without_tls(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "main.sqlite3"
            db_path.touch()
            with self.assertRaisesRegex(ValueError, "TLS certificate and private key are required"):
                agent_api.create_agent_server(
                    database_path=str(db_path),
                    encryption_key=Fernet.generate_key().decode("ascii"),
                    bind="0.0.0.0",
                    port=0,
                )

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.main_db = Path(self.tmpdir.name) / "main.sqlite3"
        self.old_tel_env = os.environ.get("TELEMETRY_DB_PATH")
        os.environ["TELEMETRY_DB_PATH"] = str(Path(self.tmpdir.name) / "main_telemetry.sqlite3")
        self.fernet = Fernet(Fernet.generate_key())
        self.conn = sqlite3.connect(self.main_db)
        self.conn.row_factory = sqlite3.Row
        self.client_id, self.machine_id = _create_base_schema(self.conn)

    def tearDown(self):
        self.conn.close()
        if self.old_tel_env is None:
            os.environ.pop("TELEMETRY_DB_PATH", None)
        else:
            os.environ["TELEMETRY_DB_PATH"] = self.old_tel_env
        self.tmpdir.cleanup()

    def _enroll_simulated_agent(self, token: str, interval: int = 60):
        ax_priv = X25519PrivateKey.generate()
        ae_priv = Ed25519PrivateKey.generate()
        ax_pub = ax_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ae_pub = ae_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        resp = enroll_agent(
            self.conn,
            self.fernet,
            {
                "enrollment_token": token,
                "agent_x25519_pub": base64.b64encode(ax_pub).decode("ascii"),
                "agent_ed25519_pub": base64.b64encode(ae_pub).decode("ascii"),
                "interval_seconds": interval,
                "agent_version": "1.0.0",
                "os": "linux",
                "arch": "amd64",
            },
        )
        sx_pub = X25519PublicKey.from_public_bytes(base64.b64decode(resp["server_x25519_pub"]))
        se_pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(resp["server_ed25519_pub"]))
        sign_msg = f"enroll|{resp['agent_uuid']}|{resp['key_generation']}|{resp['server_x25519_pub']}|{resp['hkdf_salt']}|{resp['interval_seconds']}".encode("utf-8")
        se_pub.verify(base64.b64decode(resp["signature"]), sign_msg)
        shared = ax_priv.exchange(sx_pub)
        session_key = derive_session_key(shared, base64.b64decode(resp["hkdf_salt"]), resp["agent_uuid"], resp["key_generation"])
        return resp, session_key, ae_priv

    def test_asymmetric_enroll_ingest_replay_revoke_and_reissue(self):
        prov = provision_agent_registration(
            self.conn, self.machine_id, interval_seconds=120, monitored_services=["postgresql"], fernet=self.fernet
        )
        resp, sk1, ae1 = self._enroll_simulated_agent(prov["enrollment_token"], interval=120)
        self.assertEqual(resp["key_generation"], 1)
        self.assertEqual(resp["interval_seconds"], 120)

        # Token cannot be reused.
        with self.assertRaises(PermissionError):
            self._enroll_simulated_agent(prov["enrollment_token"])

        now_ts = int(time.time())
        sample_payload = {
            "collected_at": "2026-12-12T15:00:00Z",
            "uptime_seconds": 86400,
            "cpu": {"percent": 42.5, "load_1m": 0.8},
            "memory": {"percent": 55.0, "used_bytes": 4_000_000_000, "total_bytes": 8_000_000_000},
            "disks": [{"device": "/dev/sda1", "mountpoint": "/", "percent": 61.2}],
            "tcp_connections": {"established": 25, "listen": 8, "time_wait": 4, "close_wait": 0, "total": 37},
            "services": [{"name": "postgresql", "status": "running"}],
            "processes": {"total_count": 120, "top_cpu": [], "top_memory": []},
            "hardware": {"hostname": "srv-app-01", "cpu_model": "Xeon E-2388G", "cpu_cores": 8, "cpu_threads": 16},
        }
        env1 = _seal_python_envelope(resp["agent_uuid"], 1, 1, now_ts, sk1, ae1, sample_payload)
        with open_telemetry_db(self.main_db) as tconn:
            out = ingest_encrypted_telemetry(self.conn, tconn, self.fernet, env1, now_unix=now_ts)
            self.assertEqual(out["overall_status"], "OK")

            # Replay with same seq=1 must fail.
            with self.assertRaises(PermissionError) as ctx:
                ingest_encrypted_telemetry(self.conn, tconn, self.fernet, env1, now_unix=now_ts)
            self.assertIn("replay_detected", str(ctx.exception))

            # Revoke keys and verify immediate rejection.
            revoke_agent_keys(self.conn, self.machine_id, actor_username="admin", reason="Teste revogação")
            env2 = _seal_python_envelope(resp["agent_uuid"], 1, 2, now_ts, sk1, ae1, sample_payload)
            with self.assertRaises(PermissionError) as ctx_rev:
                ingest_encrypted_telemetry(self.conn, tconn, self.fernet, env2, now_unix=now_ts)
            self.assertIn("agent_revoked", str(ctx_rev.exception))

            # Reissue for machine reinstall (generation 2).
            reissued = reissue_agent_enrollment(self.conn, self.machine_id, actor_username="admin", reason="Reinstalação")
            self.assertEqual(reissued["key_generation"], 2)
            resp2, sk2, ae2 = self._enroll_simulated_agent(reissued["enrollment_token"], interval=30)
            self.assertEqual(resp2["key_generation"], 2)

            # Old key generation must be rejected.
            with self.assertRaises(PermissionError) as ctx_old:
                ingest_encrypted_telemetry(self.conn, tconn, self.fernet, env2, now_unix=now_ts)
            self.assertIn("key_generation_mismatch", str(ctx_old.exception))

            # New key generation succeeds with seq=1.
            env_new = _seal_python_envelope(resp2["agent_uuid"], 2, 1, now_ts, sk2, ae2, sample_payload)
            out2 = ingest_encrypted_telemetry(self.conn, tconn, self.fernet, env_new, now_unix=now_ts)
            self.assertEqual(out2["status"], "ok")

    def test_mib_parser_profiles_and_push_resolution(self):
        sample_mib = """
        SYNAPSE-DEMO-MIB DEFINITIONS ::= BEGIN
        -- Comment ignored
        demoVendor MODULE-IDENTITY ::= { enterprises 99999 }
        demoSensors OBJECT IDENTIFIER ::= { demoVendor 1 }
        demoCpuTemp OBJECT-TYPE
            SYNTAX Integer32
            ::= { demoSensors 1 }
        demoFanTable OBJECT-TYPE
            SYNTAX SEQUENCE OF DemoFanEntry
            ::= { demoSensors 2 }
        END
        """
        extracted = parse_mib_file(sample_mib)
        by_lbl = {item["label"]: item for item in extracted}
        self.assertIn("demoCpuTemp", by_lbl)
        self.assertEqual(by_lbl["demoCpuTemp"]["oid"], ".1.3.6.1.4.1.99999.1.1.0")
        self.assertEqual(by_lbl["demoCpuTemp"]["mode"], "get")
        self.assertIn("demoFanTable", by_lbl)
        self.assertEqual(by_lbl["demoFanTable"]["oid"], ".1.3.6.1.4.1.99999.1.2")
        self.assertEqual(by_lbl["demoFanTable"]["mode"], "walk")

        pid = upsert_mib_profile(
            self.conn,
            name="MikroTik RouterOS",
            vendor="MikroTik",
            description="MIB MikroTik",
            oids=BUILTIN_MIB_TEMPLATES["MikroTik RouterOS"]["oids"],
            actor_username="admin",
        )
        profiles = list_mib_profiles(self.conn)
        self.assertEqual(len(profiles), 1)
        resolved = resolve_snmp_targets_with_mibs(
            self.conn,
            [{"name": "RB-Matriz", "host": "10.0.0.1", "port": 161, "version": "v2c", "community": "pub", "mib_profile_ids": [pid]}],
        )
        self.assertEqual(len(resolved[0]["mib_oids"]), len(BUILTIN_MIB_TEMPLATES["MikroTik RouterOS"]["oids"]))
        self.assertEqual(resolved[0]["mib_oids"][0]["profile"], "MikroTik RouterOS")

    def test_dashboards_grafana_and_nagvis_crud(self):
        d1 = create_client_dashboard(self.conn, self.client_id, "Operações NOC", dashboard_type="grid", rotation_seconds=15)
        d2 = create_client_dashboard(self.conn, self.client_id, "Mapa Matriz", dashboard_type="nagvis", rotation_seconds=20)
        pages = list_client_dashboards(self.conn, self.client_id)
        self.assertEqual([p["name"] for p in pages], ["Operações NOC", "Mapa Matriz"])

        # Valid 1x1 PNG header
        png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
        mime, b64 = validate_background_image(png_bytes)
        self.assertEqual(mime, "image/png")
        with self.assertRaises(ValueError):
            validate_background_image(b"<svg><script>alert(1)</script></svg>")

        update_client_dashboard(
            self.conn,
            d2,
            background_image_mime=mime,
            background_image_b64=b64,
            markers=[{"id": "mk1", "kind": "machine", "label": "SRV-01", "machine_id": self.machine_id, "x_pct": 33.5, "y_pct": 72.1}],
        )
        updated = [p for p in list_client_dashboards(self.conn, self.client_id) if p["id"] == d2][0]
        self.assertEqual(updated["background_image_mime"], "image/png")
        self.assertEqual(len(json.loads(updated["markers_json"])), 1)
        delete_client_dashboard(self.conn, d1)
        self.assertEqual(len(list_client_dashboards(self.conn, self.client_id)), 1)


    def test_machine_monitoring_modes_and_multi_machine_snmp_collector(self):
        self.conn.execute("INSERT INTO clients(id, name, company) VALUES(2, 'Beta', 'Beta SA')")
        self.conn.execute("INSERT INTO machines(id, client_id, client_machine_number, name, ip_address) VALUES(11, 1, 2, 'Switch Core', '10.0.0.10')")
        self.conn.execute("INSERT INTO machines(id, client_id, client_machine_number, name, ip_address) VALUES(12, 1, 3, 'Nobreak APC', '10.0.0.11')")
        self.conn.execute("INSERT INTO machines(id, client_id, client_machine_number, name, ip_address) VALUES(20, 2, 1, 'Switch Beta', '10.1.0.10')")
        self.conn.commit()

        res_col = configure_machine_monitoring(
            self.conn, self.machine_id,
            monitoring_mode="agent",
            fernet=self.fernet,
            is_snmp_collector=True,
            interval_seconds=60,
        )
        self.assertIn("provisioned", res_col)
        collectors = list_snmp_collector_agents(self.conn, client_id=self.client_id)
        self.assertEqual(len(collectors), 1)
        self.assertEqual(collectors[0]["machine_id"], self.machine_id)

        tpl = BUILTIN_MIB_TEMPLATES["Nobreak APC / PowerNet UPS"]
        apc_mib_id = upsert_mib_profile(self.conn, name="APC UPS", vendor=tpl["vendor"], oids=tpl["oids"])
        configure_machine_monitoring(
            self.conn, 11,
            monitoring_mode="snmp",
            fernet=self.fernet,
            snmp_collector_machine_id=self.machine_id,
            snmp_config={"version": "v2c", "community": "sw_secret_ro", "port": 161},
        )
        configure_machine_monitoring(
            self.conn, 12,
            monitoring_mode="snmp",
            fernet=self.fernet,
            snmp_collector_machine_id=self.machine_id,
            snmp_config={
                "version": "v3",
                "v3_username": "apc_user",
                "v3_security_level": "authPriv",
                "v3_auth_protocol": "SHA256",
                "v3_auth_password": "apcAuthPassword1",
                "v3_priv_protocol": "AES",
                "v3_priv_password": "apcPrivPassword1",
                "mib_profile_ids": [apc_mib_id],
            },
        )
        with self.assertRaises(ValueError):
            configure_machine_monitoring(
                self.conn, 20,
                monitoring_mode="snmp",
                fernet=self.fernet,
                snmp_collector_machine_id=self.machine_id,
                snmp_config={"version": "v2c", "community": "public"},
            )

        effective = resolve_effective_collector_snmp_targets(self.conn, self.fernet, self.machine_id)
        self.assertEqual(len(effective), 2)
        by_mid = {t["target_machine_id"]: t for t in effective}
        self.assertEqual(by_mid[11]["host"], "10.0.0.10")
        self.assertEqual(by_mid[12]["version"], "v3")
        self.assertGreaterEqual(len(by_mid[12]["mib_oids"]), 4)

        enroll_resp, sess_key, agent_ed_priv = self._enroll_simulated_agent(res_col["provisioned"]["enrollment_token"])
        payload = {
            "collected_at": "2026-12-12T16:00:00Z",
            "cpu": {"percent": 15.0, "load_1m": 0.2},
            "memory": {"percent": 30.0},
            "disks": [{"mountpoint": "/", "percent": 40.0}],
            "snmp_results": [
                {"target_machine_id": 11, "name": "Switch Core", "host": "10.0.0.10", "status": "OK", "interfaces": [{"name": "Gi0/1", "oper_status": "up"}]},
                {"target_machine_id": 12, "name": "Nobreak APC", "host": "10.0.0.11", "status": "OK", "extra_oids": {"battery_capacity_pct": {"value": 98, "unit": "%"}}},
            ],
        }
        env = _seal_python_envelope(enroll_resp["agent_uuid"], 1, 1, int(time.time()), sess_key, agent_ed_priv, payload)
        with open_telemetry_db(self.main_db) as tconn:
            ing = ingest_encrypted_telemetry(self.conn, tconn, self.fernet, env)
            tconn.commit()
            self.assertTrue(ing.get("server_signature"))
            srv_ed_pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(enroll_resp["server_ed25519_pub"]))
            reply_sign_msg = f"reply|{enroll_resp['agent_uuid']}|1|1|{ing['nonce']}|{ing['ciphertext']}".encode("utf-8")
            srv_ed_pub.verify(base64.b64decode(ing["server_signature"]), reply_sign_msg)
            rows = tconn.execute("SELECT target_machine_id, target_name FROM snmp_latest ORDER BY target_machine_id").fetchall()
            self.assertEqual([(r["target_machine_id"], r["target_name"]) for r in rows], [(11, "Switch Core"), (12, "Nobreak APC")])

    def test_granular_monitoring_rules_what_and_how(self):
        payload = {
            "cpu": {"percent": 98.0},
            "memory": {"percent": 40.0},
            "disks": [
                {"mountpoint": "/", "percent": 50.0},
                {"mountpoint": "/backup", "percent": 96.0},
            ],
            "services": [
                {"name": "postgresql", "status": "running", "known": True, "category": "Banco de Dados"},
                {"name": "cups", "status": "stopped", "known": True, "category": "Impressão"},
                {"name": "nginx", "status": "stopped", "known": True, "category": "Web"},
            ],
        }
        thresholds = {"cpu_warn": 80, "cpu_crit": 90, "ram_warn": 80, "ram_crit": 90, "disk_warn": 80, "disk_crit": 90, "tcp_warn": 1000, "tcp_crit": 5000}
        rules = {
            "metrics": {"cpu": False, "ram": True, "disks": True, "tcp": True, "network": True, "services": True, "processes": True},
            "service_rules": [
                {"name": "postgresql", "severity": "CRIT", "enabled": True},
                {"name": "cups", "severity": "INFO", "enabled": True},
                {"name": "nginx", "severity": "WARN", "enabled": True},
            ],
            "disk_rules": [
                {"mountpoint": "/backup", "warn": 90, "crit": 98, "severity": "INFO", "enabled": True},
            ],
        }
        status, alerts, _ = evaluate_telemetry_health(payload, thresholds, [], [], monitoring_rules=rules)
        self.assertEqual(status, "WARN")
        self.assertEqual(len(alerts), 1)
        self.assertIn("nginx", alerts[0]["message"])

    def test_custom_metric_universal_dashboard_widget_all_styles(self):
        client_machines = [
            {
                "machine_id": self.machine_id,
                "machine_name": "DB-01",
                "effective_status": "OK",
                "thresholds_json": "{}",
                "latest": {
                    "cpu_percent": 42.5,
                    "ram_percent": 61.0,
                    "tcp_established": 180,
                    "payload_json": json.dumps({
                        "disks": [{"mountpoint": "/var/lib/postgresql", "percent": 74.2, "used_bytes": 740, "total_bytes": 1000}],
                        "services": [{"name": "postgresql", "status": "running", "category": "Banco de Dados"}],
                    }),
                },
            }
        ]
        client_snmp = [
            {
                "collector_machine_id": self.machine_id,
                "target_name": "Nobreak APC",
                "target_host": "10.0.0.11",
                "status": "OK",
                "cpu_percent": 22.0,
                "extra_oids_json": json.dumps({"battery_capacity_pct": {"value": 97, "unit": "%", "mode": "get"}}),
            }
        ]
        w_kpi = _build_widget_render_data(
            {"type": "custom_metric", "title": "TCP", "machine_id": self.machine_id, "chart_style": "kpi", "source_kind": "system_metric", "source_key": "tcp_established"},
            client_machines, client_snmp, self.main_db,
        )
        self.assertEqual(w_kpi["kind"], "kpi")
        self.assertIn("180", w_kpi["display"])

        w_disk_bar = _build_widget_render_data(
            {"type": "custom_metric", "title": "Disco PG", "machine_id": self.machine_id, "chart_style": "bar", "source_kind": "disk", "source_key": "/var/lib/postgresql"},
            client_machines, client_snmp, self.main_db,
        )
        self.assertEqual(w_disk_bar["kind"], "bars")
        self.assertAlmostEqual(w_disk_bar["items"][0]["value"], 74.2, places=1)

        w_svc_light = _build_widget_render_data(
            {"type": "custom_metric", "title": "PostgreSQL", "machine_id": self.machine_id, "chart_style": "traffic_light", "source_kind": "service", "source_key": "postgresql"},
            client_machines, client_snmp, self.main_db,
        )
        self.assertEqual(w_svc_light["kind"], "lights")
        self.assertIn("ATIVO", w_svc_light["items"][0]["label"])

        w_oid_gauge = _build_widget_render_data(
            {"type": "custom_metric", "title": "Bateria UPS", "chart_style": "gauge", "source_kind": "snmp_oid", "snmp_target_name": "Nobreak APC", "source_key": "battery_capacity_pct"},
            client_machines, client_snmp, self.main_db,
        )
        self.assertEqual(w_oid_gauge["kind"], "gauge")
        self.assertEqual(w_oid_gauge["value"], 97.0)
        self.assertEqual(w_oid_gauge["unit"], "%")

        norm = normalize_dashboard_layout([
            {"id": "w1", "type": "custom_metric", "title": "Bateria UPS", "chart_style": "kpi", "source_kind": "snmp_oid", "source_key": "battery_capacity_pct", "snmp_target_name": "Nobreak APC", "unit": "%", "warn_threshold": 30, "crit_threshold": 15}
        ])
        self.assertEqual(norm[0]["chart_style"], "kpi")
        self.assertEqual(norm[0]["source_kind"], "snmp_oid")
        self.assertEqual(norm[0]["source_key"], "battery_capacity_pct")
        self.assertEqual(norm[0]["snmp_target_name"], "Nobreak APC")

    def test_monitoring_alerts_telegram_and_email_with_cooldown_and_recovery(self):
        # Store a Telegram bot and an SMTP account in integration_settings (encrypted with Fernet)
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS integration_settings (setting_key TEXT PRIMARY KEY, value_encrypted BLOB NOT NULL, updated_at TEXT NOT NULL)"
        )
        tg_blob = self.fernet.encrypt(json.dumps({"enabled": True, "name": "NOC Grupo", "bot_token": "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345", "chat_id": "-100123456"}).encode("utf-8"))
        smtp_blob = self.fernet.encrypt(json.dumps({"enabled": True, "smtp_host": "smtp.example.com", "smtp_port": "587", "from_email": "noc@example.com"}).encode("utf-8"))
        self.conn.execute("INSERT INTO integration_settings VALUES('ticket_telegram:noc', ?, '2026-12-12T00:00:00Z')", (tg_blob,))
        self.conn.execute("INSERT INTO integration_settings VALUES('smtp', ?, '2026-12-12T00:00:00Z')", (smtp_blob,))

        # Before enabling monitoring alerts, nothing is sent
        sent_tg, sent_em = [], []
        with open_telemetry_db(self.main_db) as tconn:
            res_off = dispatch_monitoring_alerts(
                self.conn, tconn, self.fernet,
                machine_id=self.machine_id, client_id=self.client_id,
                client_label="Cliente Monitorado", target_name="SRV-APP-01",
                previous_status="OK", new_status="CRIT",
                alerts=[{"severity": "CRIT", "message": "CPU crítica em 97%"}],
                telegram_sender=lambda tok, cid, txt: sent_tg.append((cid, txt)),
                email_sender=lambda cfg, to, sub, body: sent_em.append((to, sub, body)),
            )
            self.assertTrue(res_off["skipped"])
            self.assertEqual(len(sent_tg), 0)
            self.assertEqual(len(sent_em), 0)

            # Enable both Telegram and Email alerts with 15 min cooldown
            save_monitoring_alert_config(
                self.conn, self.fernet,
                {
                    "enabled": True,
                    "send_telegram": True,
                    "telegram_setting_ids": ["ticket_telegram:noc"],
                    "send_email": True,
                    "email_recipients": "noc@empresa.com, admin@empresa.com",
                    "notify_crit": True,
                    "notify_warn": True,
                    "notify_recovery": True,
                    "cooldown_minutes": 15,
                },
            )
            loaded = load_monitoring_alert_config(self.conn, self.fernet)
            self.assertTrue(loaded["enabled"])
            self.assertEqual(len(loaded["email_recipients"]), 2)

            # Transition OK -> CRIT dispatches to 1 Telegram + 2 Emails
            res1 = dispatch_monitoring_alerts(
                self.conn, tconn, self.fernet,
                machine_id=self.machine_id, client_id=self.client_id,
                client_label="Cliente Monitorado", target_name="SRV-APP-01",
                previous_status="OK", new_status="CRIT",
                alerts=[{"severity": "CRIT", "message": "Serviço postgresql parado"}],
                summary={"cpu_percent": 92.0, "ram_percent": 75.0, "disk_max_percent": 50.0},
                telegram_sender=lambda tok, cid, txt: sent_tg.append((cid, txt)),
                email_sender=lambda cfg, to, sub, body: sent_em.append((to, sub, body)),
            )
            tconn.commit()
            self.assertEqual(res1["sent_telegram"], 1)
            self.assertEqual(res1["sent_email"], 2)
            self.assertIn("CRÍTICO", sent_tg[0][1])
            self.assertIn("postgresql", sent_em[0][2])

            # Immediate duplicate CRIT within cooldown window is suppressed
            res_dup = dispatch_monitoring_alerts(
                self.conn, tconn, self.fernet,
                machine_id=self.machine_id, client_id=self.client_id,
                client_label="Cliente Monitorado", target_name="SRV-APP-01",
                previous_status="WARN", new_status="CRIT",
                alerts=[{"severity": "CRIT", "message": "Ainda crítico"}],
                telegram_sender=lambda tok, cid, txt: sent_tg.append((cid, txt)),
                email_sender=lambda cfg, to, sub, body: sent_em.append((to, sub, body)),
            )
            self.assertTrue(res_dup["skipped"])

            # Recovery CRIT -> OK sends recovery notification
            res_rec = dispatch_monitoring_alerts(
                self.conn, tconn, self.fernet,
                machine_id=self.machine_id, client_id=self.client_id,
                client_label="Cliente Monitorado", target_name="SRV-APP-01",
                previous_status="CRIT", new_status="OK",
                telegram_sender=lambda tok, cid, txt: sent_tg.append((cid, txt)),
                email_sender=lambda cfg, to, sub, body: sent_em.append((to, sub, body)),
            )
            self.assertEqual(res_rec["sent_telegram"], 1)
            self.assertEqual(res_rec["sent_email"], 2)
            self.assertIn("RECUPERADO", sent_tg[-1][1])


class GoAgentEndToEndIntegrationTests(unittest.TestCase):
    def test_go_agent_binary_enroll_ingest_mib_revoke_reenroll(self):
        arch = "arm64" if platform.machine().lower() in ("aarch64", "arm64") else "amd64"
        binary = Path("/home/ubuntu/controle_clientes/synapse-agent/dist") / f"synapse-agent-linux-{arch}"
        if not binary.exists():
            self.skipTest(f"Binário Go não encontrado em {binary}")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            main_db = tmp / "e2e_main.sqlite3"
            tel_db = tmp / "e2e_telemetry.sqlite3"
            agent_cfg = tmp / "agent_config.json"
            fernet_key = Fernet.generate_key().decode("ascii")
            fernet = Fernet(fernet_key.encode("ascii"))

            old_env = {k: os.environ.get(k) for k in ("DATABASE_PATH", "APP_ENCRYPTION_KEY", "TELEMETRY_DB_PATH")}
            os.environ["DATABASE_PATH"] = str(main_db)
            os.environ["APP_ENCRYPTION_KEY"] = fernet_key
            os.environ["TELEMETRY_DB_PATH"] = str(tel_db)

            try:
                conn = sqlite3.connect(main_db)
                conn.row_factory = sqlite3.Row
                _, machine_id = _create_base_schema(conn)
                mib_id = upsert_mib_profile(
                    conn,
                    name="Fortinet FortiGate",
                    vendor="Fortinet",
                    description="MIB FortiGate",
                    oids=BUILTIN_MIB_TEMPLATES["Fortinet FortiGate"]["oids"],
                    actor_username="admin",
                )
                prov = provision_agent_registration(
                    conn,
                    machine_id,
                    interval_seconds=60,
                    snmp_enabled=True,
                    snmp_targets=[
                        {
                            "name": "FG-Demo",
                            "host": "127.0.0.1",
                            "port": 16199,
                            "version": "v2c",
                            "community": "public",
                            "mib_profile_ids": [mib_id],
                        }
                    ],
                    fernet=fernet,
                )
                conn.commit()
                conn.close()

                server = agent_api.create_agent_server(
                    database_path=str(main_db),
                    encryption_key=fernet_key,
                    bind="127.0.0.1",
                    port=0,
                )
                port = server.server_address[1]
                server_url = f"http://127.0.0.1:{port}"
                th = threading.Thread(target=server.serve_forever, daemon=True)
                th.start()
                try:
                    # 1. Enroll via real Go agent binary choosing 30s interval
                    r_enroll = subprocess.run(
                        [str(binary), "enroll", "--server", server_url, "--token", prov["enrollment_token"], "--interval", "30", "--config", str(agent_cfg)],
                        capture_output=True, text=True, timeout=20,
                    )
                    self.assertEqual(r_enroll.returncode, 0, f"enroll stderr={r_enroll.stderr}\nstdout={r_enroll.stdout}")
                    self.assertIn("Pareamento concluído com sucesso", r_enroll.stdout)

                    # 2. Configure a local SNMP v3 target directly on the Go agent CLI
                    r_snmp = subprocess.run(
                        [
                            str(binary), "snmp", "add", "--config", str(agent_cfg),
                            "--name", "Switch-Local", "--host", "192.0.2.10", "--version", "v3",
                            "--v3-user", "netmon", "--v3-level", "authPriv",
                            "--v3-auth-proto", "SHA256", "--v3-auth-pass", "AuthPass123",
                            "--v3-priv-proto", "AES", "--v3-priv-pass", "PrivPass123",
                        ],
                        capture_output=True, text=True, timeout=15,
                    )
                    self.assertEqual(r_snmp.returncode, 0, r_snmp.stderr)

                    # Remove unreachable local target before running once so the test finishes fast
                    r_rm = subprocess.run(
                        [str(binary), "snmp", "remove", "--config", str(agent_cfg), "--name", "Switch-Local"],
                        capture_output=True, text=True, timeout=15,
                    )
                    self.assertEqual(r_rm.returncode, 0, r_rm.stderr)

                    # 3. Push one telemetry + hardware inventory cycle from real Go binary
                    r_once = subprocess.run(
                        [str(binary), "once", "--config", str(agent_cfg)],
                        capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(r_once.returncode, 0, f"once stderr={r_once.stderr}\nstdout={r_once.stdout}")
                    self.assertIn("Envio concluído", r_once.stdout)

                    # Verify server persisted telemetry & hardware inventory
                    with open_telemetry_db(main_db) as tconn:
                        latest = tconn.execute("SELECT * FROM telemetry_latest WHERE machine_id=?", (machine_id,)).fetchone()
                        hw = tconn.execute("SELECT * FROM hardware_inventory WHERE machine_id=?", (machine_id,)).fetchone()
                        self.assertIsNotNone(latest)
                        self.assertIsNotNone(hw)
                        self.assertGreater(hw["ram_total_bytes"], 0)
                        self.assertGreater(hw["cpu_threads"], 0)
                        go_payload = json.loads(latest["payload_json"] or "{}")
                        go_plugins = {p["name"] for p in (go_payload.get("local_plugins") or []) if isinstance(p, dict)}
                        self.assertIn("Synapse: OS Updates & Reboot", go_plugins)
                        self.assertIn("Synapse: Security Logs", go_plugins)
                        go_top_mem = (go_payload.get("processes") or {}).get("top_memory") or []
                        self.assertTrue(len(go_top_mem) > 0)
                        self.assertTrue(all(p.get("name") for p in go_top_mem))
                        self.assertTrue(any(float(p.get("mem_percent") or 0) > 0 for p in go_top_mem))

                    # Verify Go agent received server-pushed Fortinet MIB OIDs, verified Ed25519 server_signature,
                    # and sealed SNMP credentials at rest (never writing plaintext community/passwords to disk)
                    raw_disk_text = agent_cfg.read_text(encoding="utf-8")
                    saved_cfg = json.loads(raw_disk_text)
                    self.assertEqual(saved_cfg["last_seq"], 1)
                    self.assertEqual(saved_cfg["interval_seconds"], 30)
                    self.assertTrue(saved_cfg.get("server_snmp_sealed_b64"))
                    self.assertNotIn("server_snmp_targets", saved_cfg)
                    self.assertNotIn("public", raw_disk_text)
                    r_snmp_list = subprocess.run(
                        [str(binary), "snmp", "list", "--config", str(agent_cfg)],
                        capture_output=True, text=True, timeout=15,
                    )
                    self.assertEqual(r_snmp_list.returncode, 0, r_snmp_list.stderr)
                    self.assertIn("FG-Demo", r_snmp_list.stdout)
                    self.assertIn("mib_oids=", r_snmp_list.stdout)

                    # 4. Revoke keys on server and confirm Go agent detects revocation
                    with sqlite3.connect(main_db) as c:
                        c.row_factory = sqlite3.Row
                        revoke_agent_keys(c, machine_id, actor_username="admin", reason="Troca de máquina")
                        c.commit()
                    r_revoked = subprocess.run(
                        [str(binary), "once", "--config", str(agent_cfg)],
                        capture_output=True, text=True, timeout=20,
                    )
                    self.assertNotEqual(r_revoked.returncode, 0)
                    saved_cfg_rev = json.loads(agent_cfg.read_text(encoding="utf-8"))
                    self.assertTrue(saved_cfg_rev["revoked"])

                    # 5. Reissue enrollment token (generation 2), re-enroll and push again
                    with sqlite3.connect(main_db) as c:
                        c.row_factory = sqlite3.Row
                        reissued = reissue_agent_enrollment(c, machine_id, actor_username="admin", reason="Reinstalação")
                        c.commit()
                    r_reenroll = subprocess.run(
                        [str(binary), "enroll", "--server", server_url, "--token", reissued["enrollment_token"], "--interval", "60", "--config", str(agent_cfg)],
                        capture_output=True, text=True, timeout=20,
                    )
                    self.assertEqual(r_reenroll.returncode, 0, r_reenroll.stderr)
                    self.assertIn("v2", r_reenroll.stdout)

                    r_once2 = subprocess.run(
                        [str(binary), "once", "--config", str(agent_cfg)],
                        capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(r_once2.returncode, 0, r_once2.stderr)

                    # 6. Remote Synapse plugin push via Ed25519-signed reply + SHA-256 verification + perfdata discovery
                    from telemetry import (
                        discover_client_monitoring_items,
                        set_plugin_machines,
                        upsert_agent_plugin,
                    )
                    synapse_script = (
                        "#!/bin/sh\n"
                        'echo \'P "Synapse Queue Demo" queue_depth=17;10;50|latency_ms=4.5ms;100;500 Fila ativa 17 itens\'\n'
                    )
                    with sqlite3.connect(main_db) as c:
                        c.row_factory = sqlite3.Row
                        pid = upsert_agent_plugin(
                            c,
                            name="Synapse: Queue Demo",
                            filename="synapse_queue_demo.sh",
                            script_content=synapse_script,
                            source_type="builtin_synapse",
                            target_os="linux",
                            interpreter="sh",
                            interval_seconds=0,
                            timeout_seconds=8,
                            enabled=True,
                            actor_username="admin",
                        )
                        set_plugin_machines(c, pid, [machine_id], actor_username="admin")
                        c.commit()

                    # Enable opt-in remote plugins via CLI and run 2 cycles (1st syncs plugin, 2nd executes & sends perfdata)
                    r_pl_mode = subprocess.run(
                        [str(binary), "plugins", "mode", "--allow-remote=true", "--config", str(agent_cfg)],
                        capture_output=True, text=True, timeout=15,
                    )
                    self.assertEqual(r_pl_mode.returncode, 0, r_pl_mode.stderr)
                    r_once3 = subprocess.run(
                        [str(binary), "once", "--config", str(agent_cfg)],
                        capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(r_once3.returncode, 0, r_once3.stderr)
                    r_once4 = subprocess.run(
                        [str(binary), "once", "--config", str(agent_cfg)],
                        capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(r_once4.returncode, 0, r_once4.stderr)

                    with open_telemetry_db(main_db) as tconn:
                        latest_row = dict(tconn.execute("SELECT * FROM telemetry_latest WHERE machine_id=?", (machine_id,)).fetchone())
                    payload_back = json.loads(latest_row["payload_json"])
                    pl_names = [p["name"] for p in (payload_back.get("local_plugins") or [])]
                    self.assertIn("Synapse Queue Demo", pl_names)
                    # Builtin Synapse Linux checks should also be present
                    self.assertTrue(any(n.startswith("Synapse:") for n in pl_names), f"builtin Synapse checks missing: {pl_names}")
                    self.assertTrue(all("checkmk" not in n.lower() for n in pl_names), f"unexpected checkmk name in native checks: {pl_names}")

                    # Verify discover_client_monitoring_items surfaces the remote Synapse plugin AND its perfdata metrics
                    discovered = discover_client_monitoring_items(
                        [{"machine_id": machine_id, "client_machine_number": 1, "machine_name": "GoHost-01", "latest": latest_row}],
                        [],
                    )
                    found_keys = {(d["source_kind"], d["source_key"]) for d in discovered}
                    self.assertIn(("local_plugin", "Synapse Queue Demo"), found_keys)
                    self.assertIn(("local_plugin_metric", "Synapse Queue Demo::queue_depth"), found_keys)
                    self.assertIn(("local_plugin_metric", "Synapse Queue Demo::latency_ms"), found_keys)
                finally:
                    server.shutdown()
                    server.server_close()
            finally:
                for k, v in old_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_checkmk_mkp_importer_and_dashboard_item_discovery(self):
        """Verify .mkp package parsing (agent scripts + SNMPTree -> MIB) and rich dashboard item discovery/rendering."""
        import io
        import tarfile
        from monitoring_ui import _build_custom_metric_render_data
        from telemetry import discover_client_monitoring_items, parse_checkmk_mkp_package

        # Build a realistic synthetic Checkmk Exchange .mkp (tar.gz with info.json, agents.tar, agent_based.tar)
        agents_buf = io.BytesIO()
        with tarfile.open(fileobj=agents_buf, mode="w") as tf_a:
            sc_bytes = b'#!/bin/sh\necho \'0 "Custom MKP Check" temp_c=38C;50;70 OK\'\n'
            ti = tarfile.TarInfo("plugins/mk_custom_temp.sh")
            ti.size = len(sc_bytes)
            tf_a.addfile(ti, io.BytesIO(sc_bytes))

        ab_buf = io.BytesIO()
        with tarfile.open(fileobj=ab_buf, mode="w") as tf_b:
            py_src = (
                "from cmk.agent_based.v2 import SNMPTree\n"
                "fetch = SNMPTree(base='.1.3.6.1.4.1.2011.6.174.1.2.100.1', oids=['1', '2', '3'])\n"
            ).encode("utf-8")
            ti2 = tarfile.TarInfo("huawei_ups.py")
            ti2.size = len(py_src)
            tf_b.addfile(ti2, io.BytesIO(py_src))

        mkp_buf = io.BytesIO()
        with tarfile.open(fileobj=mkp_buf, mode="w:gz") as outer:
            info_bytes = json.dumps({
                "name": "huawei_ups_pack",
                "title": "Huawei UPS & Temp Pack",
                "version": "2.1.0",
                "author": "Community",
                "description": "Monitora UPS Huawei e temperatura local",
            }).encode("utf-8")
            for fname, data in [
                ("info.json", info_bytes),
                ("agents.tar", agents_buf.getvalue()),
                ("agent_based.tar", ab_buf.getvalue()),
            ]:
                ti = tarfile.TarInfo(fname)
                ti.size = len(data)
                outer.addfile(ti, io.BytesIO(data))

        parsed = parse_checkmk_mkp_package(mkp_buf.getvalue(), "huawei_ups_pack-2.1.0.mkp")
        self.assertEqual(parsed["title"], "Huawei UPS & Temp Pack")
        self.assertEqual(len(parsed["agent_scripts"]), 1)
        self.assertEqual(parsed["agent_scripts"][0]["filename"], "mk_custom_temp.sh")
        self.assertEqual(parsed["agent_scripts"][0]["target_os"], "linux")
        self.assertEqual(len(parsed["snmp_oids"]), 3)
        self.assertEqual(parsed["snmp_oids"][0]["oid"], ".1.3.6.1.4.1.2011.6.174.1.2.100.1.1")

        # Verify discover_client_monitoring_items + _build_custom_metric_render_data for all sources
        sample_payload = {
            "disks": [{"mountpoint": "/var", "device": "/dev/vda2", "fstype": "ext4", "percent": 61.5, "used_bytes": 60 * 1024**3, "total_bytes": 100 * 1024**3}],
            "services": [{"name": "postgresql", "status": "running", "known": True, "category": "Banco de Dados", "display_name": "PostgreSQL"}],
            "processes": {"top_cpu": [{"pid": 123, "name": "postgres", "cpu_percent": 18.4, "mem_percent": 9.2}], "running_names": ["postgres"]},
            "network": {"interfaces": [{"name": "ens18", "bytes_recv": 512 * 1024**2, "bytes_sent": 128 * 1024**2, "errin": 0, "errout": 0}]},
            "local_plugins": [{
                "name": "Synapse: NTP / Clock Sync",
                "status": "OK",
                "summary": "Offset 1.4 ms",
                "source": "builtin_synapse",
                "metrics": [{"name": "ntp_offset_ms", "value": 1.4, "unit": "ms", "warn": 100.0, "crit": 500.0}],
            }],
        }
        fake_machine = {
            "machine_id": 10,
            "client_machine_number": 1,
            "machine_name": "DB-Prod",
            "effective_status": "OK",
            "latest": {
                "collected_at": "2026-12-12T17:00:00Z",
                "cpu_percent": 33.2,
                "ram_percent": 58.1,
                "disk_max_percent": 61.5,
                "payload_json": json.dumps(sample_payload),
            },
        }
        fake_snmp = {
            "collector_machine_id": 10,
            "target_name": "SW-Core",
            "target_host": "10.0.0.1",
            "status": "OK",
            "cpu_percent": 22.0,
            "ram_percent": 41.0,
            "interfaces_up": 2,
            "interfaces_down": 1,
            "sys_uptime_seconds": 72000,
            "interfaces_json": json.dumps([
                {"index": 1, "name": "Gi0/1", "oper_status": "up", "speed_mbps": 1000, "in_octets": 500 * 1024**2, "out_octets": 250 * 1024**2}
            ]),
            "extra_oids_json": json.dumps({
                "board_temp": {"oid": ".1.3.6.1.4.1.14988.1.1.3.10.0", "mode": "get", "unit": "C", "profile": "MikroTik", "value": "44"},
                "cisco_temp": {"oid": ".1.3.6.1.4.1.9.9.13.1.3.1.3", "mode": "walk", "unit": "C", "profile": "Cisco", "values": {"1": "39", "2": "47"}},
            }),
        }
        items = discover_client_monitoring_items([fake_machine], [fake_snmp])
        pairs = {(i["source_kind"], i["source_key"]) for i in items}
        for expected in [
            ("system_metric", "cpu_percent"),
            ("disk", "/var"),
            ("service", "postgresql"),
            ("process", "postgres|cpu"),
            ("net_interface", "ens18|bytes_recv"),
            ("local_plugin", "Synapse: NTP / Clock Sync"),
            ("local_plugin_metric", "Synapse: NTP / Clock Sync::ntp_offset_ms"),
            ("snmp_metric", "cpu_percent"),
            ("snmp_interface", "Gi0/1|status"),
            ("snmp_interface", "Gi0/1|in_mb"),
            ("snmp_oid", "board_temp"),
            ("snmp_oid", "cisco_temp"),
            ("snmp_oid", "cisco_temp::2"),
        ]:
            self.assertIn(expected, pairs, f"item esperado ausente na descoberta: {expected}")

        # Render key new source kinds cleanly
        r_pm = _build_custom_metric_render_data(
            {"chart_style": "kpi", "source_kind": "local_plugin_metric", "source_key": "Synapse: NTP / Clock Sync::ntp_offset_ms", "machine_id": 10},
            fake_machine, [fake_snmp], Path("/tmp/unused.db"),
        )
        self.assertEqual(r_pm["kind"], "kpi")
        self.assertIn("1.4", r_pm["display"])

        r_sif = _build_custom_metric_render_data(
            {"chart_style": "traffic_light", "source_kind": "snmp_interface", "source_key": "Gi0/1|status", "snmp_target_name": "SW-Core"},
            fake_machine, [fake_snmp], Path("/tmp/unused.db"),
        )
        self.assertEqual(r_sif["kind"], "lights")
        self.assertEqual(r_sif["items"][0]["color"], "#22C55E")
        self.assertIn("UP", r_sif["items"][0]["label"])

        r_walk_sub = _build_custom_metric_render_data(
            {"chart_style": "kpi", "source_kind": "snmp_oid", "source_key": "cisco_temp::2", "snmp_target_name": "SW-Core", "unit": "C"},
            fake_machine, [fake_snmp], Path("/tmp/unused.db"),
        )
        self.assertEqual(r_walk_sub["kind"], "kpi")
        self.assertIn("47", r_walk_sub["display"])

    def test_seven_monitoring_enhancements_end_to_end(self):
        """Validate all 7 enhancements: system-time line charts, critical disk legend+selection,
        custom monitoring PDF reports (all 5 modes), top processes real names & mem_percent,
        hardware disks total_bytes in GB/TB, OS updates & security logs checks, and per-machine traffic light."""
        from contextlib import contextmanager
        from datetime import datetime, timedelta, timezone
        from monitoring_reports import build_monitoring_report_data, load_monitoring_snapshot_for_reports
        from monitoring_ui import (
            _build_traffic_light_options,
            _build_widget_render_data,
            _format_bps,
            _format_local_time_label,
            _proc_mem_pct,
            _resolve_machine_traffic_light,
            _select_network_rate_unit,
        )
        from telemetry import (
            evaluate_telemetry_health,
            format_bytes_human,
            format_hardware_disks_display,
            resolve_critical_disk,
            update_machine_monitoring_preferences,
        )

        # Item 5: hardware disk inventory total_bytes always in multiples (MB/GB/TB)
        self.assertEqual(format_bytes_human(500 * 1024**3), "500.00 GB")
        self.assertEqual(format_bytes_human(2 * 1024**4), "2.00 TB")

        # Network traffic unit auto-scaling (>1000 KB/s -> MB/s, >1000 MB/s -> GB/s, >1000 GB/s -> TB/s)
        self.assertEqual(_select_network_rate_unit([500 * 1024])[0], "KB/s")
        self.assertEqual(_select_network_rate_unit([1000 * 1024])[0], "KB/s")
        self.assertEqual(_select_network_rate_unit([1001 * 1024])[0], "MB/s")
        self.assertEqual(_select_network_rate_unit([1000 * 1024**2])[0], "MB/s")
        self.assertEqual(_select_network_rate_unit([1001 * 1024**2])[0], "GB/s")
        self.assertEqual(_select_network_rate_unit([1000 * 1024**3])[0], "GB/s")
        self.assertEqual(_select_network_rate_unit([1001 * 1024**3])[0], "TB/s")
        self.assertTrue(_format_bps(2500 * 1024).endswith("MB/s"))
        self.assertTrue(_format_bps(1500 * 1024**2).endswith("GB/s"))
        self.assertTrue(_format_bps(1200 * 1024**3).endswith("TB/s"))
        hw_disp = format_hardware_disks_display([
            {"device": "/dev/nvme0n1p1", "mountpoint": "/", "fstype": "ext4", "total_bytes": 512 * 1024**3},
            {"device": "/dev/sdb1", "mountpoint": "/data", "fstype": "xfs", "total_bytes": 2 * 1024**4},
        ])
        self.assertEqual(hw_disp[0]["total_bytes"], "512.00 GB")
        self.assertEqual(hw_disp[1]["total_bytes"], "2.00 TB")

        with tempfile.TemporaryDirectory() as td:
            main_db = Path(td) / "main.sqlite3"
            old_tel = os.environ.get("TELEMETRY_DB_PATH")
            os.environ["TELEMETRY_DB_PATH"] = str(Path(td) / "main_telemetry.sqlite3")
            fernet = Fernet(Fernet.generate_key())

            @contextmanager
            def _db_ctx():
                c = sqlite3.connect(main_db)
                c.row_factory = sqlite3.Row
                try:
                    yield c
                    c.commit()
                finally:
                    c.close()

            def _enroll_sim(conn, token: str):
                ax_priv = X25519PrivateKey.generate()
                ae_priv = Ed25519PrivateKey.generate()
                ax_pub = ax_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                ae_pub = ae_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                resp = enroll_agent(
                    conn, fernet,
                    {
                        "enrollment_token": token,
                        "agent_x25519_pub": base64.b64encode(ax_pub).decode("ascii"),
                        "agent_ed25519_pub": base64.b64encode(ae_pub).decode("ascii"),
                        "interval_seconds": 60,
                        "agent_version": "1.0.0",
                        "os": "linux",
                        "arch": "arm64",
                    },
                )
                sx_pub = X25519PublicKey.from_public_bytes(base64.b64decode(resp["server_x25519_pub"]))
                shared = ax_priv.exchange(sx_pub)
                sk = derive_session_key(shared, base64.b64decode(resp["hkdf_salt"]), resp["agent_uuid"], resp["key_generation"])
                return resp, sk, ae_priv

            try:
                with _db_ctx() as conn:
                    c1, m1 = _create_base_schema(conn)
                    conn.execute("ALTER TABLE machines ADD COLUMN operating_system TEXT DEFAULT ''")
                    conn.execute("ALTER TABLE machines ADD COLUMN category TEXT DEFAULT 'Servidor'")
                    cur2 = conn.execute("INSERT INTO clients(name, company) VALUES('Contato Beta', 'Cliente Beta')")
                    c2 = int(cur2.lastrowid)
                    cur_m2 = conn.execute(
                        "INSERT INTO machines(client_id, client_machine_number, name, ip_address, operating_system, category) VALUES(?, 1, 'SRV-WEB-02', '10.0.2.20', 'Debian 12', 'Servidor')",
                        (c2,),
                    )
                    m2 = int(cur_m2.lastrowid)
                    prov1 = provision_agent_registration(conn, m1, monitored_services=["postgresql", "nginx"], fernet=fernet)
                    prov2 = provision_agent_registration(conn, m2, monitored_services=["nginx"], fernet=fernet)
                    r1, sk1, ae1 = _enroll_sim(conn, prov1["enrollment_token"])
                    r2, sk2, ae2 = _enroll_sim(conn, prov2["enrollment_token"])

                now_utc = datetime.now(timezone.utc)
                ts1 = (now_utc - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
                ts2 = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
                now_unix = int(time.time())

                payload_m1 = {
                    "collected_at": ts2,
                    "uptime_seconds": 864000,
                    "cpu": {"percent": 28.5, "load_1m": 0.9},
                    "memory": {"percent": 64.2, "used_bytes": 10 * 1024**3, "total_bytes": 16 * 1024**3},
                    "disks": [
                        {"device": "/dev/sda1", "mountpoint": "/", "fstype": "ext4", "total_bytes": 100 * 1024**3, "used_bytes": 42 * 1024**3, "percent": 42.0},
                        {"device": "/dev/sdb1", "mountpoint": "/var/lib/postgresql", "fstype": "xfs", "total_bytes": 1024**4, "used_bytes": 780 * 1024**3, "percent": 76.2},
                    ],
                    "services": [
                        {"name": "postgresql", "status": "running", "category": "Banco de Dados"},
                        {"name": "nginx", "status": "running", "category": "Servidor Web / Proxy"},
                    ],
                    "processes": {
                        "total_count": 142,
                        "top_cpu": [{"pid": 101, "name": "postgres: writer", "cpu_percent": 11.4, "mem_percent": 18.7, "rss_bytes": 3 * 1024**3}],
                        "top_memory": [
                            {"pid": 101, "name": "postgres: writer", "cpu_percent": 11.4, "mem_percent": 18.7, "rss_bytes": 3 * 1024**3},
                            {"pid": 202, "name": "python3 (worker_sync.py)", "cpu_percent": 2.1, "mem_percent": 6.4, "rss_bytes": 1 * 1024**3},
                        ],
                        "running_names": ["postgres: writer", "python3 (worker_sync.py)"],
                    },
                    "local_plugins": [
                        {"name": "Synapse: OS Updates & Reboot", "status": "WARN", "summary": "5 atualizacao(oes) pendente(s) (2 de seguranca)", "source": "builtin_synapse"},
                        {"name": "Synapse: Security Logs", "status": "CRIT", "summary": "18 falha(s) de autenticacao (SSH/sudo/PAM) na ultima hora", "source": "builtin_synapse"},
                        {"name": "Synapse: NTP / Clock Sync", "status": "OK", "summary": "Relogio sincronizado", "source": "builtin_synapse"},
                    ],
                    "hardware": {
                        "hostname": "srv-db-01",
                        "manufacturer": "Dell",
                        "model": "PowerEdge R640",
                        "cpu_model": "Intel Xeon Gold",
                        "cpu_cores": 16,
                        "cpu_threads": 32,
                        "ram_total_bytes": 16 * 1024**3,
                        "os_name": "Ubuntu",
                        "os_version": "24.04",
                        "disks": [
                            {"device": "/dev/sda1", "mountpoint": "/", "fstype": "ext4", "total_bytes": 100 * 1024**3},
                            {"device": "/dev/sdb1", "mountpoint": "/var/lib/postgresql", "fstype": "xfs", "total_bytes": 1024**4},
                        ],
                    },
                }
                payload_m2 = {
                    "collected_at": ts2,
                    "uptime_seconds": 36000,
                    "cpu": {"percent": 14.0, "load_1m": 0.2},
                    "memory": {"percent": 31.0, "used_bytes": 2 * 1024**3, "total_bytes": 8 * 1024**3},
                    "disks": [
                        {"device": "/dev/vda1", "mountpoint": "/", "fstype": "ext4", "total_bytes": 80 * 1024**3, "used_bytes": 24 * 1024**3, "percent": 30.0},
                    ],
                    "services": [
                        {"name": "nginx", "status": "stopped", "category": "Servidor Web / Proxy"},
                    ],
                    "processes": {"total_count": 70, "top_memory": [{"pid": 301, "name": "nginx", "cpu_percent": 0.4, "mem_percent": 3.5, "rss_bytes": 256 * 1024**2}]},
                    "local_plugins": [
                        {"name": "Synapse: OS Updates & Reboot", "status": "OK", "summary": "Sistema atualizado (apt)", "source": "builtin_synapse"},
                        {"name": "Synapse: Security Logs", "status": "OK", "summary": "Sem erros criticos de seguranca na ultima hora", "source": "builtin_synapse"},
                    ],
                }

                with _db_ctx() as conn, open_telemetry_db(main_db) as tconn:
                    env1a = _seal_python_envelope(r1["agent_uuid"], 1, 1, now_unix - 10, sk1, ae1, {**payload_m1, "collected_at": ts1})
                    env1b = _seal_python_envelope(r1["agent_uuid"], 1, 2, now_unix, sk1, ae1, payload_m1)
                    env2a = _seal_python_envelope(r2["agent_uuid"], 1, 1, now_unix, sk2, ae2, payload_m2)
                    ingest_encrypted_telemetry(conn, tconn, fernet, env1a, now_unix=now_unix - 10)
                    ingest_encrypted_telemetry(conn, tconn, fernet, env1b, now_unix=now_unix)
                    ingest_encrypted_telemetry(conn, tconn, fernet, env2a, now_unix=now_unix)

                    # Item 2: choose "/" explicitly as critical disk for m1 (instead of /var/lib/postgresql 76.2%)
                    rules_after_disk = update_machine_monitoring_preferences(conn, m1, critical_disk_mount="/")
                    self.assertEqual(rules_after_disk["critical_disk_mount"], "/")

                    # Item 7: choose "Synapse: Security Logs" as the traffic light item for m1
                    rules_after_tl = update_machine_monitoring_preferences(
                        conn, m1,
                        traffic_light_item={
                            "source_kind": "local_plugin",
                            "source_key": "Synapse: Security Logs",
                            "snmp_target_name": "",
                            "label": "Synapse: Security Logs",
                        },
                    )
                    self.assertEqual(rules_after_tl["traffic_light_item"]["source_key"], "Synapse: Security Logs")
                    self.assertEqual(rules_after_tl["critical_disk_mount"], "/")

                with _db_ctx() as conn:
                    reg1_updated = dict(conn.execute("SELECT * FROM agent_registrations WHERE machine_id=?", (m1,)).fetchone())
                _, _, summary_eval = evaluate_telemetry_health(
                    payload_m1,
                    json.loads(reg1_updated["thresholds_json"] or "{}"),
                    json.loads(reg1_updated["monitored_services_json"] or "[]"),
                    json.loads(reg1_updated["monitored_processes_json"] or "[]"),
                    monitoring_rules=reg1_updated["monitoring_rules_json"],
                )
                self.assertAlmostEqual(summary_eval["disk_max_percent"], 42.0, places=1)

                enriched, snmp_rows = load_monitoring_snapshot_for_reports(_db_ctx, main_db, None)
                m1_item = next(x for x in enriched if int(x["machine_id"]) == m1)

                # Item 2: resolve_critical_disk & gauge_disk include mountpoint legend
                crit_d = resolve_critical_disk(m1_item["latest"], m1_item["monitoring_rules_json"])
                self.assertEqual(crit_d["mountpoint"], "/")
                self.assertTrue(crit_d["is_configured"])
                self.assertAlmostEqual(crit_d["percent"], 42.0, places=1)
                w_disk = _build_widget_render_data({"type": "gauge_disk", "machine_id": m1}, enriched, snmp_rows, main_db)
                self.assertIn("/", w_disk["subtitle"])
                self.assertAlmostEqual(w_disk["value"], 42.0, places=1)

                # Item 1: line chart labels use system local time (HH:MM) and x_title = Hora do sistema
                w_line = _build_widget_render_data({"type": "line_resources", "machine_id": m1, "window_hours": 6}, enriched, snmp_rows, main_db)
                self.assertEqual(w_line["kind"], "line")
                self.assertEqual(w_line["x_title"], "Hora do sistema")
                self.assertEqual(len(w_line["labels"]), 2)
                self.assertEqual(w_line["labels"][-1], _format_local_time_label(ts2, 6))
                self.assertIn("Disco (/)", w_line["series"][2]["name"])

                # Item 4: Top processes by memory reads mem_percent and real process names
                self.assertEqual(_proc_mem_pct({"mem_percent": 18.7}), 18.7)
                w_proc = _build_widget_render_data({"type": "bar_top_processes", "machine_id": m1}, enriched, snmp_rows, main_db)
                self.assertEqual(w_proc["items"][0]["label"], "postgres: writer (101)")
                self.assertAlmostEqual(w_proc["items"][0]["value"], 18.7, places=1)
                self.assertIn("GB", w_proc["items"][0]["display"])

                # Item 7: custom traffic light reflects chosen plugin status (CRIT)
                tl_opts = _build_traffic_light_options(m1_item, snmp_rows)
                self.assertGreater(len(tl_opts), 5)
                self.assertEqual(tl_opts[0]["source_kind"], "overall")
                self.assertTrue(all(o.get("display") and o.get("label") for o in tl_opts))
                self.assertTrue(any(o["source_key"] == "Synapse: Security Logs" for o in tl_opts))
                tl_res = _resolve_machine_traffic_light(m1_item, snmp_rows, main_db)
                self.assertTrue(tl_res["is_custom"])
                self.assertEqual(tl_res["status"], "CRIT")
                self.assertIn("Security Logs", tl_res["item_label"])

                # Item 3: all 5 custom monitoring report modes generate valid data + real PDF A4 bytes
                from io import BytesIO
                from reportlab.lib import colors
                from reportlab.lib.pagesizes import A4, landscape
                from reportlab.lib.styles import getSampleStyleSheet
                from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

                def _build_pdf_test(title, summary, sections, company, logo):
                    buf = BytesIO()
                    doc = SimpleDocTemplate(buf, pagesize=landscape(A4))
                    styles = getSampleStyleSheet()
                    story = [Paragraph(f"{company} — {title}", styles["Title"]), Spacer(1, 8)]
                    for line in summary:
                        story.append(Paragraph(str(line), styles["Normal"]))
                    for sec in sections:
                        story.append(Spacer(1, 8))
                        story.append(Paragraph(sec["title"], styles["Heading2"]))
                        data = [sec["headers"], *(sec["rows"] or [["Sem registros"] + [""] * (len(sec["headers"]) - 1)])]
                        tbl = Table([[Paragraph(str(cell), styles["BodyText"]) for cell in row] for row in data])
                        tbl.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.grey)]))
                        story.append(tbl)
                    doc.build(story)
                    return buf.getvalue()

                for mode_name, kwargs in [
                    ("client", {"client_id": c1}),
                    ("machines", {}),
                    ("services", {}),
                    ("specific_services", {"service_names": ["nginx"]}),
                    ("specific_machines", {"machine_ids": [m1]}),
                ]:
                    r_title, r_summary, r_sections = build_monitoring_report_data(
                        mode=mode_name,
                        enriched=enriched,
                        snmp_rows=snmp_rows,
                        db_path=main_db,
                        window_hours=24,
                        **kwargs,
                    )
                    self.assertTrue(r_title)
                    self.assertTrue(r_sections)
                    if mode_name == "specific_services":
                        self.assertEqual(len(r_sections[1]["rows"]), 2)
                    if mode_name == "specific_machines":
                        hw_sec = next(s for s in r_sections if "Hardware" in s["title"])
                        self.assertIn("TB", hw_sec["rows"][0][6])
                        self.assertIn("GB", hw_sec["rows"][0][6])
                    pdf_bytes = _build_pdf_test(r_title, r_summary, r_sections, "Synapse TI", None)
                    self.assertTrue(pdf_bytes.startswith(b"%PDF-"), f"PDF inválido no modo {mode_name}")
                    self.assertGreater(len(pdf_bytes), 1500)

                # Auto-refresh defaults (1 minute) and live DB reload via _load_enriched_monitoring_data
                from monitoring_ui import (
                    DEFAULT_PANEL_REFRESH_LABEL,
                    PANEL_REFRESH_OPTIONS,
                    _load_enriched_monitoring_data,
                )
                self.assertEqual(PANEL_REFRESH_OPTIONS[DEFAULT_PANEL_REFRESH_LABEL], 60)
                self.assertIsNone(PANEL_REFRESH_OPTIONS["Desativada"])
                self.assertGreaterEqual(len(PANEL_REFRESH_OPTIONS), 5)

                before_enr, _ = _load_enriched_monitoring_data(_db_ctx, main_db, None)
                m1_before = next(x for x in before_enr if int(x["machine_id"]) == m1)
                self.assertAlmostEqual(float(m1_before["latest"]["cpu_percent"]), 28.5, places=1)

                # Push a newer sample from the agent and verify _load_enriched_monitoring_data picks it up live
                updated_payload = {
                    **payload_m1,
                    "collected_at": (now_utc + timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "cpu": {"percent": 73.4, "load_1m": 2.4},
                }
                with _db_ctx() as conn, open_telemetry_db(main_db) as tconn:
                    env1c = _seal_python_envelope(r1["agent_uuid"], 1, 3, now_unix + 60, sk1, ae1, updated_payload)
                    ingest_encrypted_telemetry(conn, tconn, fernet, env1c, now_unix=now_unix + 60)

                after_enr, _ = _load_enriched_monitoring_data(_db_ctx, main_db, None)
                m1_after = next(x for x in after_enr if int(x["machine_id"]) == m1)
                self.assertAlmostEqual(float(m1_after["latest"]["cpu_percent"]), 73.4, places=1)

                # Critical disk and traffic_light_item MUST survive update_agent_policy when omitted
                from telemetry import update_agent_policy
                with _db_ctx() as conn:
                    update_agent_policy(
                        conn, m1,
                        interval_seconds=60,
                        offline_after_seconds=180,
                        thresholds={"cpu_warn": 80, "cpu_crit": 95, "ram_warn": 80, "ram_crit": 95, "disk_warn": 80, "disk_crit": 95, "tcp_warn": 500, "tcp_crit": 1500},
                        monitored_services=["postgresql", "nginx"],
                        monitored_processes=[],
                        snmp_enabled=False,
                        snmp_targets=[],
                        fernet=fernet,
                        monitoring_rules={"metrics": {"cpu": True, "ram": True, "disks": True, "tcp": True, "network": True, "services": True, "processes": True}},
                    )
                    kept_rules = json.loads(conn.execute("SELECT monitoring_rules_json FROM agent_registrations WHERE machine_id=?", (m1,)).fetchone()["monitoring_rules_json"])
                self.assertEqual(kept_rules.get("critical_disk_mount"), "/")
                self.assertEqual((kept_rules.get("traffic_light_item") or {}).get("source_key"), "Synapse: Security Logs")

                # Gauge HTML centering & non-overlapping title/subtitle for %, size, speed, count
                from monitoring_ui import _make_gauge_html
                pal = {"surface": "#161B22", "border": "#303B49", "text": "#E6EDF3", "muted": "#A7B3C2"}
                g_pct = _make_gauge_html("CPU", 42.5, 80, 95, pal, subtitle="Load 1m: 0.90")
                self.assertIn('viewBox="0 0 240 132"', g_pct)
                self.assertIn('x="120" y="86" text-anchor="middle" dominant-baseline="middle"', g_pct)
                self.assertIn("42.5%", g_pct)
                self.assertIn("Load 1m: 0.90", g_pct)
                g_spd = _make_gauge_html("Rede RX", 1250.4, 2000, 5000, pal, unit="MB/s", display_text="1250.45 MB/s", subtitle="eth0")
                self.assertIn("1250.45 MB/s", g_spd)
                self.assertIn('text-anchor="middle" dominant-baseline="middle"', g_spd)
            finally:
                if old_tel is None:
                    os.environ.pop("TELEMETRY_DB_PATH", None)
                else:
                    os.environ["TELEMETRY_DB_PATH"] = old_tel


if __name__ == "__main__":
    unittest.main()
