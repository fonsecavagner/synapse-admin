# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Encrypted scheduled database backups for Synapse Admin; independent of app.py."""
from __future__ import annotations
import argparse, base64, datetime as dt, hashlib, json, logging, math, os, sys, time
from database import connect as database_connect, default_database_target, Error
import hmac
from pathlib import Path
from cryptography.fernet import Fernet
from postgres_backup import create_encrypted_postgres_backup
try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None

ITERATIONS = 600_000
PREFIX = "synapse_auto_backup_"
REQUIRED_TABLES = {"users", "audit_logs", "clients", "machines", "accesses"}
AUDIT_RETENTION_YEARS = 5
DEFAULT_AUTO_BACKUP_CONFIG = {
    "enabled": False,
    "schedule": "weekly",
    "weekday": 6,  # Domingo (0=segunda .. 6=domingo)
    "month_day": 1,
    "time": "02:00",
    "destination": "",
    "max_copies": 12,
    "retention_years": 5,
    "storage_limit_mb": 1024,
    "encryption_password": "",
}

class WorkerError(RuntimeError): pass

class JsonLogger:
    def __init__(self): self.logger = logging.getLogger("synapse_backup")
    def emit(self, event, **fields):
        allowed = {"event": str(event)[:64], **{k: v for k,v in fields.items() if k in {"status", "type", "count"}}}
        print(json.dumps(allowed, separators=(",", ":")), flush=True)

def _fernet(key):
    if not key: raise WorkerError("missing encryption key")
    try: return Fernet(key.encode() if isinstance(key, str) else key)
    except Exception as exc: raise WorkerError("invalid encryption key") from exc

def decrypt_json_setting(value, app_key):
    """Decode DBAPI bytes/text containing Fernet-encrypted UTF-8 JSON object."""
    try:
        decoded = _fernet(app_key).decrypt(value.encode() if isinstance(value, str) else bytes(value))
        result = json.loads(decoded.decode("utf-8"))
        if not isinstance(result, dict): raise ValueError("not object")
        return result
    except Exception as exc: raise WorkerError("invalid encrypted setting") from exc

def validate_config(config):
    if not isinstance(config, dict): raise ValueError("configuration must be an object")
    if not isinstance(config.get("enabled"), bool): raise ValueError("enabled must be boolean")
    if config.get("schedule") not in ("weekly", "monthly"): raise ValueError("invalid schedule")
    if type(config.get("weekday")) is not int or not 0 <= config["weekday"] <= 6: raise ValueError("invalid weekday")
    if type(config.get("month_day")) is not int or not 1 <= config["month_day"] <= 28: raise ValueError("invalid month_day")
    try: dt.datetime.strptime(config.get("time", ""), "%H:%M")
    except (ValueError, TypeError) as exc: raise ValueError("invalid time") from exc
    dest = config.get("destination")
    if not isinstance(dest, str) or not os.path.isabs(dest): raise ValueError("destination must be absolute")
    if type(config.get("max_copies")) is not int or not 1 <= config["max_copies"] <= 100: raise ValueError("invalid max_copies")
    retention = config.get("retention_years")
    if type(retention) not in (int, float) or not math.isfinite(retention) or not 0 <= retention <= 5: raise ValueError("invalid retention_years")
    storage_limit = config.get("storage_limit_mb")
    if type(storage_limit) not in (int, float) or not math.isfinite(storage_limit) or storage_limit <= 0: raise ValueError("invalid storage_limit_mb")
    configured_password = config.get("encryption_password", "")
    if not isinstance(configured_password, str): raise ValueError("invalid encryption_password")
    if configured_password and len(configured_password) < 12: raise ValueError("encryption_password must contain at least 12 characters")
    return config

def derive_backup_password(app_key, dedicated_key=None):
    """Derive a reproducible backup password independent from database settings."""
    source = dedicated_key or app_key
    if not source: raise WorkerError("missing backup key")
    if isinstance(source, str): source = source.encode("utf-8")
    # HMAC output encoded as URL-safe text yields a strong, portable password.
    return base64.urlsafe_b64encode(hmac.new(source, b"synapse-auto-backup-v1", hashlib.sha256).digest()).decode("ascii")

def select_backup_password(config, app_key, dedicated_key=None):
    """Use the configured secret for new files; retain derivation for legacy configs."""
    configured = config.get("encryption_password") if isinstance(config, dict) else None
    return configured or derive_backup_password(app_key, dedicated_key)

def next_run(config, now=None):
    """Return next local scheduled datetime (strictly after now)."""
    validate_config(config)
    now = now or dt.datetime.now().replace(second=0, microsecond=0)
    hour, minute = map(int, config["time"].split(":"))
    candidate = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    for offset in range(1, 8 if config["schedule"] == "weekly" else 32):
        day = candidate.date() + dt.timedelta(days=offset)
        if config["schedule"] == "weekly" and day.weekday() != config["weekday"]: continue
        if config["schedule"] == "monthly" and day.day != config["month_day"]: continue
        result = dt.datetime.combine(day, dt.time(hour, minute), tzinfo=now.tzinfo)
        if result > now: return result
    raise RuntimeError("could not calculate schedule")

def due_now(config, now=None, last_run=None):
    validate_config(config)
    if not config["enabled"]: return False
    now = now or dt.datetime.now()
    threshold = next_run(config, (last_run or now - dt.timedelta(seconds=1)))
    return now >= threshold

class FileLock:
    """Non-blocking cross-platform exclusive lock held for context lifetime."""
    def __init__(self, path): self.path = Path(path); self.file = None
    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.file = open(self.path, "a+b")
        try:
            if os.name == "nt":
                import msvcrt
                self.file.seek(0); msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (OSError, ImportError):
            self.file.close(); self.file = None; raise WorkerError("worker already running") from None
        return self
    def __exit__(self, *_):
        if self.file:
            try:
                if os.name == "nt":
                    import msvcrt
                    self.file.seek(0); msvcrt.locking(self.file.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self.file.fileno(), fcntl.LOCK_UN)
            finally: self.file.close()

def load_config(db_path, app_key):
    with database_connect(db_path, schema="app") as conn:
        row = conn.execute("SELECT value_encrypted FROM integration_settings WHERE setting_key=%s", ("automatic_backup",)).fetchone()
    if not row: raise WorkerError("automatic backup config missing")
    return validate_config(decrypt_json_setting(row[0], app_key))

def save_state(db_path, app_key, state):
    """Store only timestamp and status metadata in the encrypted integration_settings value."""
    payload = {"last_run": state["last_run"], "status": "success"}
    encrypted = _fernet(app_key).encrypt(json.dumps(payload, separators=(",", ":")).encode())
    with database_connect(db_path, schema="app") as conn:
        conn.execute("INSERT INTO integration_settings(setting_key,value_encrypted,updated_at,updated_by) VALUES(%s,%s,%s,%s) ON CONFLICT(setting_key) DO UPDATE SET value_encrypted=excluded.value_encrypted,updated_at=excluded.updated_at,updated_by=excluded.updated_by", ("automatic_backup_state", encrypted, dt.datetime.now().isoformat(timespec="seconds"), "system"))

def load_state(db_path, app_key):
    try:
        with database_connect(db_path, schema="app") as conn:
            row = conn.execute("SELECT value_encrypted FROM integration_settings WHERE setting_key=%s", ("automatic_backup_state",)).fetchone()
        if not row: return {}
        state = decrypt_json_setting(row[0], app_key)
        if state.get("status") != "success" or not isinstance(state.get("last_run"), str): return {}
        return state
    except Error:
        return {}

def _safe_backups(destination):
    return sorted((p for p in Path(destination).glob(PREFIX + "*.enc") if p.is_file() and not p.is_symlink()), key=lambda p: (p.stat().st_mtime, p.name))

def cleanup_backups(destination, retention_years, max_copies, storage_limit_mb, now=None):
    """Delete only matching auto-backups; enforce age, count and 90% quota."""
    root = Path(destination)
    now = now or dt.datetime.now().timestamp()
    cutoff = now - retention_years * 365.2425 * 86400
    backups = _safe_backups(root)
    for path in backups:
        if path.stat().st_mtime < cutoff: path.unlink()
    backups = _safe_backups(root)
    while len(backups) > max_copies:
        backups.pop(0).unlink()
    limit = storage_limit_mb * 1024 * 1024 * .9
    backups = _safe_backups(root)
    total = sum(p.stat().st_size for p in backups)
    while total > limit and backups:
        oldest = backups.pop(0)
        size = oldest.stat().st_size
        oldest.unlink(); total -= size
    if total > limit: raise WorkerError("storage quota cannot be met")
    return len(backups)

def folder_usage_bytes(destination):
    """Measure regular files inside the configured local backup folder without following symlinks."""
    root = Path(destination)
    if not root.exists():
        return 0
    total = 0
    for entry in root.iterdir():
        if entry.is_file() and not entry.is_symlink():
            try:
                total += entry.stat().st_size
            except OSError:
                pass
    return total

def _five_years_ago_iso(now):
    reference = now if now.tzinfo is not None else now.replace(tzinfo=dt.UTC)
    try:
        cutoff = reference.replace(year=reference.year - AUDIT_RETENTION_YEARS)
    except ValueError:
        cutoff = reference.replace(year=reference.year - AUDIT_RETENTION_YEARS, day=28)
    return cutoff.isoformat(timespec="seconds")

def purge_expired_audit_logs(db_path, now=None, actor="backup-worker"):
    """Purge only audit_logs older than 5 years and record an auditable purge entry atomically."""
    now = now or dt.datetime.now(dt.UTC)
    cutoff_iso = _five_years_ago_iso(now)
    stamp_iso = (now if now.tzinfo is not None else now.replace(tzinfo=dt.UTC)).isoformat(timespec="seconds")
    conn = database_connect(db_path, schema="app")
    try:
        conn.execute("BEGIN")
        columns = {row[0] for row in conn.execute("SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='audit_logs'")}
        if not {"action", "details", "created_at"}.issubset(columns):
            conn.commit()
            return 0
        count = int(conn.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE created_at <> '' AND created_at < %s",
            (cutoff_iso,),
        ).fetchone()[0])
        if count <= 0:
            conn.commit()
            return 0
        conn.execute("DELETE FROM audit_logs WHERE created_at <> '' AND created_at < %s", (cutoff_iso,))
        details = json.dumps(
            {"purged_count": count, "cutoff": cutoff_iso, "retention_years": AUDIT_RETENTION_YEARS},
            separators=(",", ":"),
            sort_keys=True,
        )
        values = {
            "user_id": None,
            "username": actor,
            "action": "AUDIT_RETENTION_PURGE",
            "entity_type": "audit_logs",
            "entity_id": "",
            "details": details,
            "created_at": stamp_iso,
        }
        selected = [(k, v) for k, v in values.items() if k in columns]
        cols_sql = ",".join(k for k, _ in selected)
        placeholders = ",".join("%s" for _ in selected)
        conn.execute(f"INSERT INTO audit_logs({cols_sql}) VALUES({placeholders})", [v for _, v in selected])
        conn.commit()
        return count
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()

def record_storage_quota_alert(db_path, destination, storage_limit_mb, now=None):
    """Alert admins when backup folder still exceeds 90% after removing old auto-backups; never delete business data."""
    used_bytes = folder_usage_bytes(destination)
    limit_bytes = float(storage_limit_mb) * 1024.0 * 1024.0
    threshold_bytes = limit_bytes * 0.9
    if used_bytes <= threshold_bytes:
        return False
    now = now or dt.datetime.now(dt.UTC)
    stamp_iso = (now if now.tzinfo is not None else now.replace(tzinfo=dt.UTC)).isoformat(timespec="seconds")
    used_mb = round(used_bytes / (1024.0 * 1024.0), 2)
    percent = round((used_bytes / limit_bytes) * 100.0, 1) if limit_bytes > 0 else 100.0
    dedupe_key = f"backup-storage-quota:{stamp_iso[:10]}"
    conn = database_connect(db_path, schema="app")
    try:
        conn.execute("BEGIN")
        tables = {row[0] for row in conn.execute("SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema() AND table_type='BASE TABLE'")}
        if {"users", "user_notifications"}.issubset(tables):
            title = "Espaço da pasta de backups acima de 90%"
            body = (
                f"A pasta configurada de backups automáticos está usando {used_mb:.2f} MB ({percent:.1f}% do limite de "
                f"{float(storage_limit_mb):.0f} MB) mesmo após limpar backups automáticos antigos. "
                "Nenhum dado de negócio nem auditoria recente foi removido; revise a pasta ou amplie o limite."
            )
            conn.execute(
                "INSERT INTO user_notifications(user_id,dedupe_key,title,body,target_page,created_at,last_reminded_on) "
                "SELECT id,%s,%s,%s,%s,%s,%s FROM users WHERE active=1 AND role='admin'",
                (dedupe_key, title, body, "Backup e restauração", stamp_iso, stamp_iso[:10]),
            )
        if "audit_logs" in tables:
            columns = {row[0] for row in conn.execute("SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='audit_logs'")}
            if {"action", "details", "created_at"}.issubset(columns):
                details = json.dumps(
                    {"used_mb": used_mb, "limit_mb": float(storage_limit_mb), "percent": percent},
                    separators=(",", ":"),
                    sort_keys=True,
                )
                values = {
                    "user_id": None,
                    "username": "backup-worker",
                    "action": "BACKUP_STORAGE_QUOTA_ALERT",
                    "entity_type": "backup",
                    "entity_id": "",
                    "details": details,
                    "created_at": stamp_iso,
                }
                selected = [(k, v) for k, v in values.items() if k in columns]
                cols_sql = ",".join(k for k, _ in selected)
                placeholders = ",".join("%s" for _ in selected)
                conn.execute(f"INSERT INTO audit_logs({cols_sql}) VALUES({placeholders})", [v for _, v in selected])
        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()
    return True

def create_backup(db_path, config, password, now=None):
    """Create an encrypted PostgreSQL custom archive."""
    validate_config(config)
    destination = Path(config["destination"])
    destination.mkdir(parents=True, exist_ok=True)
    try:
        target = str(db_path or default_database_target())
        stamp = (now or dt.datetime.now()).strftime("%Y%m%d_%H%M%S_%f")
        final = destination / f"{PREFIX}{stamp}.enc"
        if destination.is_symlink():
            raise WorkerError("backup destination cannot be a symlink")
        if os.name == "posix":
            os.chmod(destination, 0o700)
        return create_encrypted_postgres_backup(final, password, target)
    except Exception as exc:
        raise WorkerError(f"PostgreSQL backup failed: {type(exc).__name__}: {exc}") from exc

def run_once(db_path, app_key, logger=None, now=None, dedicated_key=None):
    logger = logger or JsonLogger()
    config = load_config(db_path, app_key)
    if not config["enabled"]: return False
    now = now or dt.datetime.now()
    state = {}
    # New archives use the configured secret. Existing archives are immutable and
    # remain decryptable with the password used when each file was created.
    password = select_backup_password(config, app_key, dedicated_key)
    create_backup(db_path, config, password, now)
    try:
        cleanup_backups(config["destination"], config["retention_years"], config["max_copies"], config["storage_limit_mb"], now.timestamp())
    except WorkerError:
        record_storage_quota_alert(db_path, config["destination"], config["storage_limit_mb"], now=now)
        logger.emit("backup_storage_alert", status="warning")
    else:
        if record_storage_quota_alert(db_path, config["destination"], config["storage_limit_mb"], now=now):
            logger.emit("backup_storage_alert", status="warning")
    purged = purge_expired_audit_logs(db_path, now=now)
    if purged:
        logger.emit("audit_retention_purge", status="success", count=purged)
    state["last_run"] = now.isoformat(timespec="seconds")
    save_state(db_path, app_key, state)
    logger.emit("backup_complete", status="success")
    return True

def main(argv=None):
    if load_dotenv is not None:
        load_dotenv(Path(__file__).resolve().parent / ".env", override=False)
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--database", default=os.environ.get("DATABASE_URL", default_database_target()))
    args = parser.parse_args(argv)
    db_path = args.database
    app_key = os.environ.get("APP_ENCRYPTION_KEY", "")
    dedicated_key = os.environ.get("SYNAPSE_AUTO_BACKUP_KEY", "")
    if not db_path or not app_key:
        print(json.dumps({"event":"backup_error","type":"ConfigurationError"}), file=sys.stderr); return 2
    logger = JsonLogger()
    try:
        lock_path = Path(os.environ.get("SYNAPSE_BACKUP_LOCK", Path(__file__).resolve().parent / ".synapse-backup-worker.lock"))
        with FileLock(str(lock_path)):
            if args.once:
                run_once(db_path, app_key, logger, dedicated_key=dedicated_key); return 0
            last_error = None   # evita repetir o mesmo erro a cada 30 s
            while True:
                try:
                    config = load_config(db_path, app_key)
                    saved = load_state(db_path, app_key)
                    try: last_run = dt.datetime.fromisoformat(saved["last_run"])
                    except (KeyError, ValueError, TypeError): last_run = None
                    if due_now(config, last_run=last_run): run_once(db_path, app_key, logger, dedicated_key=dedicated_key)
                    last_error = None
                except WorkerError as exc:
                    if str(exc) != "automatic backup config missing":
                        if last_error != type(exc).__name__:
                            logger.emit("backup_error", type=type(exc).__name__)
                        last_error = type(exc).__name__
                except Exception as exc:
                    # No primeiro boot o banco ainda não tem as tabelas (o
                    # painel as cria ao iniciar): espera sem poluir o journal.
                    name = type(exc).__name__
                    transient = "UndefinedTable" in name or "does not exist" in str(exc)
                    if last_error != name:
                        if transient: logger.emit("backup_waiting_schema", type=name)
                        else: logger.emit("backup_error", type=name)
                    last_error = name
                time.sleep(30)
    except Exception as exc:
        logger.emit("backup_error", type=type(exc).__name__); return 1

if __name__ == "__main__": raise SystemExit(main())
