"""Database abstraction supporting PostgreSQL (production/Docker) and SQLite (local/test fallback)."""

from contextlib import contextmanager
import json
import sqlite3
import threading
from typing import Any, Iterator

from app.config import get_settings

try:
    import psycopg2
    import psycopg2.extras
except ImportError:  # pragma: no cover
    psycopg2 = None


_LOCK = threading.RLock()
_SQLITE_MEM_CONN: sqlite3.Connection | None = None


def is_postgres(database_url: str | None = None) -> bool:
    """Return True if the configured database URL points to PostgreSQL."""
    url = database_url or get_settings().database_url
    return url.startswith("postgres://") or url.startswith("postgresql://")


def _sqlite_path(database_url: str) -> str:
    if database_url == "sqlite:///:memory:":
        return ":memory:"
    if database_url.startswith("sqlite:///"):
        return database_url[len("sqlite:///") :]
    return database_url


class DBWrapper:
    """Lightweight unified SQL wrapper for SQLite and PostgreSQL."""

    def __init__(self, conn: Any, postgres: bool) -> None:
        self.conn = conn
        self.postgres = postgres

    def _adapt_query(self, query: str) -> str:
        if self.postgres:
            return query.replace("?", "%s")
        return query

    def execute(self, query: str, params: tuple[Any, ...] | list[Any] = ()) -> Any:
        adapted = self._adapt_query(query)
        if self.postgres:
            cur = self.conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
            cur.execute(adapted, params)
            return cur
        return self.conn.execute(adapted, params)

    def fetchone(self, query: str, params: tuple[Any, ...] | list[Any] = ()) -> dict[str, Any] | None:
        cur = self.execute(query, params)
        row = cur.fetchone()
        if row is None:
            return None
        return dict(row)

    def fetchall(self, query: str, params: tuple[Any, ...] | list[Any] = ()) -> list[dict[str, Any]]:
        cur = self.execute(query, params)
        rows = cur.fetchall()
        return [dict(r) for r in rows]

    def insert_returning_id(self, query: str, params: tuple[Any, ...] | list[Any] = ()) -> int:
        if self.postgres:
            row = self.fetchone(f"{query} RETURNING id", params)
            return int(row["id"])  # type: ignore[index]
        cur = self.execute(query, params)
        return int(cur.lastrowid)


@contextmanager
def get_db(database_url: str | None = None) -> Iterator[DBWrapper]:
    """Yield a transactional database wrapper and commit or rollback automatically."""
    url = database_url or get_settings().database_url
    if is_postgres(url):
        if psycopg2 is None:
            raise RuntimeError("psycopg2 is required for PostgreSQL connections")
        conn = psycopg2.connect(url)
        try:
            wrapper = DBWrapper(conn, postgres=True)
            yield wrapper
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
    else:
        path = _sqlite_path(url)
        with _LOCK:
            global _SQLITE_MEM_CONN
            if path == ":memory:":
                if _SQLITE_MEM_CONN is None:
                    _SQLITE_MEM_CONN = sqlite3.connect(":memory:", check_same_thread=False)
                    _SQLITE_MEM_CONN.row_factory = sqlite3.Row
                    _SQLITE_MEM_CONN.execute("PRAGMA foreign_keys = ON")
                conn = _SQLITE_MEM_CONN
                close_conn = False
            else:
                conn = sqlite3.connect(path, check_same_thread=False)
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA foreign_keys = ON")
                close_conn = True
            try:
                wrapper = DBWrapper(conn, postgres=False)
                yield wrapper
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                if close_conn:
                    conn.close()


def reset_memory_db() -> None:
    """Reset the shared in-memory SQLite connection (used in tests)."""
    global _SQLITE_MEM_CONN
    with _LOCK:
        if _SQLITE_MEM_CONN is not None:
            _SQLITE_MEM_CONN.close()
            _SQLITE_MEM_CONN = None


def init_db(database_url: str | None = None) -> None:
    """Create all SentinelWAF tables if they do not exist."""
    url = database_url or get_settings().database_url
    pg = is_postgres(url)
    pk = "SERIAL PRIMARY KEY" if pg else "INTEGER PRIMARY KEY AUTOINCREMENT"
    ts_default = "CURRENT_TIMESTAMP"

    statements = [
        f"""
        CREATE TABLE IF NOT EXISTS organizations (
            id {pk},
            name TEXT NOT NULL,
            plan TEXT NOT NULL DEFAULT 'cloud',
            created_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS users (
            id {pk},
            org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            email TEXT NOT NULL UNIQUE,
            full_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'admin',
            permissions_json TEXT NOT NULL DEFAULT '["manage_websites","manage_firewall","view_reports","approve_rules"]',
            two_factor_enabled INTEGER NOT NULL DEFAULT 0,
            session_timeout_minutes INTEGER NOT NULL DEFAULT 480,
            created_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            ip_address TEXT NOT NULL DEFAULT '',
            user_agent TEXT NOT NULL DEFAULT '',
            is_revoked INTEGER NOT NULL DEFAULT 0,
            expires_at INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS password_reset_tokens (
            id {pk},
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            token_hash TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            used INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS websites (
            id {pk},
            org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            domain TEXT NOT NULL,
            origin_url TEXT NOT NULL,
            protection_enabled INTEGER NOT NULL DEFAULT 1,
            status TEXT NOT NULL DEFAULT 'active',
            last_scan_score INTEGER,
            last_scan_json TEXT NOT NULL DEFAULT '{{}}',
            last_scanned_at TIMESTAMP,
            created_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS firewall_configs (
            id {pk},
            org_id INTEGER NOT NULL UNIQUE REFERENCES organizations(id) ON DELETE CASCADE,
            mode TEXT NOT NULL DEFAULT 'blocking',
            rate_limit_requests INTEGER NOT NULL DEFAULT 60,
            rate_limit_window_seconds INTEGER NOT NULL DEFAULT 60,
            ip_block_duration_seconds INTEGER NOT NULL DEFAULT 300,
            ip_allowlist_json TEXT NOT NULL DEFAULT '[]',
            ip_blocklist_json TEXT NOT NULL DEFAULT '[]',
            blocked_ports_json TEXT NOT NULL DEFAULT '[]',
            ml_sensitivity REAL NOT NULL DEFAULT 0.65,
            auto_response_enabled INTEGER NOT NULL DEFAULT 1,
            auto_ban_high_risk_ips INTEGER NOT NULL DEFAULT 0,
            updated_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS firewall_rules (
            id {pk},
            org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            rule_code TEXT NOT NULL,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            pattern TEXT NOT NULL,
            target_field TEXT NOT NULL DEFAULT 'any',
            severity TEXT NOT NULL DEFAULT 'high',
            enabled INTEGER NOT NULL DEFAULT 1,
            is_custom INTEGER NOT NULL DEFAULT 0,
            description TEXT NOT NULL DEFAULT '',
            created_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS security_events (
            id {pk},
            org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            website_id INTEGER REFERENCES websites(id) ON DELETE SET NULL,
            website_domain TEXT NOT NULL DEFAULT '',
            source_ip TEXT NOT NULL,
            destination_ip TEXT NOT NULL DEFAULT '',
            source_port INTEGER,
            destination_port INTEGER,
            protocol TEXT NOT NULL DEFAULT '',
            direction TEXT NOT NULL DEFAULT 'inbound',
            packet_count INTEGER NOT NULL DEFAULT 1,
            method TEXT NOT NULL DEFAULT 'GET',
            endpoint TEXT NOT NULL,
            attack_type TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            risk_score REAL NOT NULL DEFAULT 0,
            ml_anomaly_score REAL NOT NULL DEFAULT 0,
            matched_rule TEXT NOT NULL DEFAULT '',
            action_taken TEXT NOT NULL,
            detection_status TEXT NOT NULL DEFAULT '',
            enforcement_status TEXT NOT NULL DEFAULT '',
            false_positive_mitigated INTEGER NOT NULL DEFAULT 0,
            sanitized_snippet TEXT NOT NULL DEFAULT '',
            created_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS rule_recommendations (
            id {pk},
            org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            title TEXT NOT NULL,
            recommendation_type TEXT NOT NULL,
            reason TEXT NOT NULL,
            proposed_payload_json TEXT NOT NULL,
            risk_score REAL NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'pending',
            reviewed_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
            created_at TIMESTAMP DEFAULT {ts_default},
            reviewed_at TIMESTAMP
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS attack_reports (
            id {pk},
            org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            period TEXT NOT NULL,
            total_requests INTEGER NOT NULL,
            blocked_requests INTEGER NOT NULL,
            allowed_requests INTEGER NOT NULL,
            top_attack_type TEXT NOT NULL DEFAULT 'None',
            summary_json TEXT NOT NULL DEFAULT '{{}}',
            created_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS unified_security_configs (
            id {pk},
            org_id INTEGER NOT NULL UNIQUE REFERENCES organizations(id) ON DELETE CASCADE,
            security_profile TEXT NOT NULL DEFAULT 'essential',
            offline_mode_enabled INTEGER NOT NULL DEFAULT 1,
            force_offline INTEGER NOT NULL DEFAULT 0,
            ips_enabled INTEGER NOT NULL DEFAULT 1,
            ips_sensitivity TEXT NOT NULL DEFAULT 'balanced',
            vpn_enabled INTEGER NOT NULL DEFAULT 1,
            vpn_subnet TEXT NOT NULL DEFAULT '10.8.0.0/24',
            vpn_require_mfa INTEGER NOT NULL DEFAULT 1,
            dns_shield_enabled INTEGER NOT NULL DEFAULT 1,
            dns_doh_enabled INTEGER NOT NULL DEFAULT 1,
            dns_blocked_domains_json TEXT NOT NULL DEFAULT '["malicious-c2.example","phish-login.test"]',
            app_protection_enabled INTEGER NOT NULL DEFAULT 1,
            pricing_tier TEXT NOT NULL DEFAULT 'community',
            updated_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS web_control_policies (
            id {pk},
            org_id INTEGER NOT NULL UNIQUE REFERENCES organizations(id) ON DELETE CASCADE,
            url_mode TEXT NOT NULL DEFAULT 'blacklist',
            url_whitelist_json TEXT NOT NULL DEFAULT '[]',
            url_blacklist_json TEXT NOT NULL DEFAULT '[]',
            blocked_categories_json TEXT NOT NULL DEFAULT '["adult","gambling","malware_phishing"]',
            blocked_apps_json TEXT NOT NULL DEFAULT '[]',
            https_inspection_enabled INTEGER NOT NULL DEFAULT 1,
            https_legal_consent INTEGER NOT NULL DEFAULT 1,
            malware_protection_enabled INTEGER NOT NULL DEFAULT 1,
            block_dangerous_downloads INTEGER NOT NULL DEFAULT 1,
            blocked_extensions_json TEXT NOT NULL DEFAULT '[".exe",".bat",".cmd",".vbs",".ps1",".scr",".msi"]',
            phishing_protection_enabled INTEGER NOT NULL DEFAULT 1,
            access_rules_json TEXT NOT NULL DEFAULT '[]',
            bandwidth_limit_mbps INTEGER NOT NULL DEFAULT 50,
            max_download_mb INTEGER NOT NULL DEFAULT 100,
            limit_streaming INTEGER NOT NULL DEFAULT 0,
            priority_domains_json TEXT NOT NULL DEFAULT '["edu","wikipedia.org","coursera.org"]',
            updated_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS security_incidents (
            id {pk},
            org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            incident_code TEXT NOT NULL,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            confidence REAL NOT NULL DEFAULT 0.0,
            status TEXT NOT NULL DEFAULT 'New',
            source_ip TEXT NOT NULL DEFAULT '',
            target_host TEXT NOT NULL DEFAULT '',
            correlation_reason TEXT NOT NULL DEFAULT '',
            event_count INTEGER NOT NULL DEFAULT 1,
            first_seen TIMESTAMP DEFAULT {ts_default},
            last_seen TIMESTAMP DEFAULT {ts_default},
            assigned_to TEXT NOT NULL DEFAULT '',
            resolution_summary TEXT NOT NULL DEFAULT '',
            false_positive_reason TEXT NOT NULL DEFAULT '',
            evidence_json TEXT NOT NULL DEFAULT '{{}}',
            created_at TIMESTAMP DEFAULT {ts_default},
            updated_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS incident_notes (
            id {pk},
            org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            incident_id INTEGER NOT NULL REFERENCES security_incidents(id) ON DELETE CASCADE,
            author_email TEXT NOT NULL,
            note_type TEXT NOT NULL DEFAULT 'note',
            content TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS threat_intel_entries (
            id {pk},
            org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            indicator TEXT NOT NULL,
            indicator_type TEXT NOT NULL DEFAULT 'ip',
            reputation TEXT NOT NULL DEFAULT 'Unknown',
            confidence REAL NOT NULL DEFAULT 0.0,
            provider TEXT NOT NULL DEFAULT 'Local Telemetry Evidence',
            reason TEXT NOT NULL DEFAULT '',
            evidence_json TEXT NOT NULL DEFAULT '{{}}',
            first_seen TIMESTAMP DEFAULT {ts_default},
            last_seen TIMESTAMP DEFAULT {ts_default},
            retrieved_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS threat_intel_providers (
            id {pk},
            org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            provider_key TEXT NOT NULL,
            display_name TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 0,
            api_configured INTEGER NOT NULL DEFAULT 0,
            config_json TEXT NOT NULL DEFAULT '{{}}',
            last_sync_at TIMESTAMP,
            updated_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS discovered_hosts (
            id {pk},
            org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            ip_address TEXT NOT NULL,
            hostname TEXT NOT NULL DEFAULT 'Unknown',
            mac_address TEXT NOT NULL DEFAULT 'Unknown',
            os_name TEXT NOT NULL DEFAULT 'Unknown',
            device_type TEXT NOT NULL DEFAULT 'Unknown',
            open_ports_json TEXT NOT NULL DEFAULT '[]',
            services_json TEXT NOT NULL DEFAULT '[]',
            applications_json TEXT NOT NULL DEFAULT '[]',
            event_count INTEGER NOT NULL DEFAULT 0,
            risk_level TEXT NOT NULL DEFAULT 'info',
            security_status TEXT NOT NULL DEFAULT 'Monitored',
            first_seen TIMESTAMP DEFAULT {ts_default},
            last_seen TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS saved_searches (
            id {pk},
            org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            filters_json TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS user_table_preferences (
            id {pk},
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            table_key TEXT NOT NULL,
            preferences_json TEXT NOT NULL,
            updated_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS alert_rules (
            id {pk},
            org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            rule_name TEXT NOT NULL,
            trigger_type TEXT NOT NULL,
            min_severity TEXT NOT NULL DEFAULT 'HIGH',
            channel TEXT NOT NULL DEFAULT 'in_app',
            target TEXT NOT NULL DEFAULT '',
            cooldown_seconds INTEGER NOT NULL DEFAULT 300,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS notifications (
            id {pk},
            org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            alert_rule_id INTEGER REFERENCES alert_rules(id) ON DELETE SET NULL,
            dedup_key TEXT NOT NULL DEFAULT '',
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'MEDIUM',
            channel TEXT NOT NULL DEFAULT 'in_app',
            delivery_status TEXT NOT NULL DEFAULT 'delivered',
            delivery_error TEXT NOT NULL DEFAULT '',
            acknowledged INTEGER NOT NULL DEFAULT 0,
            acknowledged_by TEXT NOT NULL DEFAULT '',
            acknowledged_at TIMESTAMP,
            escalated INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS lan_devices (
            id {pk},
            org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            ip_address TEXT NOT NULL,
            mac_address TEXT NOT NULL DEFAULT 'Unknown',
            hostname TEXT NOT NULL DEFAULT 'Unknown',
            manufacturer TEXT NOT NULL DEFAULT 'Unknown',
            device_type TEXT NOT NULL DEFAULT 'Unknown',
            interface_name TEXT NOT NULL DEFAULT '',
            subnet TEXT NOT NULL DEFAULT '',
            is_gateway INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'Online',
            previous_macs_json TEXT NOT NULL DEFAULT '[]',
            duplicate_ip_detected INTEGER NOT NULL DEFAULT 0,
            open_ports_json TEXT NOT NULL DEFAULT '[]',
            suspicious_ports_json TEXT NOT NULL DEFAULT '[]',
            allowlisted INTEGER NOT NULL DEFAULT 0,
            blocklisted INTEGER NOT NULL DEFAULT 0,
            is_newly_joined INTEGER NOT NULL DEFAULT 0,
            first_seen TIMESTAMP DEFAULT {ts_default},
            last_seen TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS active_proxy_tunnels (
            id {pk},
            org_id INTEGER NOT NULL DEFAULT 1,
            domain TEXT NOT NULL,
            port INTEGER NOT NULL DEFAULT 443,
            source_ip TEXT NOT NULL DEFAULT '127.0.0.1',
            source_port INTEGER,
            remote_ip TEXT NOT NULL DEFAULT '',
            protocol TEXT NOT NULL DEFAULT 'HTTPS',
            started_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id {pk},
            org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            actor_email TEXT NOT NULL DEFAULT '',
            actor_role TEXT NOT NULL DEFAULT '',
            action TEXT NOT NULL,
            resource_type TEXT NOT NULL DEFAULT '',
            resource_id TEXT NOT NULL DEFAULT '',
            details_json TEXT NOT NULL DEFAULT '{{}}',
            source_ip TEXT NOT NULL DEFAULT '',
            created_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS firebase_sync_log (
            id {pk},
            org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            collection_path TEXT NOT NULL,
            document_id TEXT NOT NULL,
            payload_json TEXT NOT NULL DEFAULT '{{}}',
            status TEXT NOT NULL DEFAULT 'queued',
            error_message TEXT NOT NULL DEFAULT '',
            synced_at TIMESTAMP,
            created_at TIMESTAMP DEFAULT {ts_default}
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS dlp_sync_items (
            id {pk},
            org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            item_type TEXT NOT NULL,
            dlp_item_id INTEGER NOT NULL,
            sentinel_event_id INTEGER,
            sentinel_incident_id INTEGER,
            synced_at TIMESTAMP DEFAULT {ts_default},
            UNIQUE(org_id, item_type, dlp_item_id)
        )
        """,
    ]

    with get_db(url) as db:
        for stmt in statements:
            db.execute(stmt)

    # Run each column migration in its own transaction so PostgreSQL never aborts subsequent statements.
    migrations = [
        ("unified_security_configs", "pricing_tier", "TEXT NOT NULL DEFAULT 'community'"),
        ("users", "firebase_uid", "TEXT NOT NULL DEFAULT ''"),
        ("unified_security_configs", "force_offline", "INTEGER NOT NULL DEFAULT 0"),
        ("firewall_configs", "blocked_ports_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("firewall_configs", "auto_ban_high_risk_ips", "INTEGER NOT NULL DEFAULT 0"),
        ("websites", "last_scan_score", "INTEGER"),
        ("websites", "last_scan_json", "TEXT NOT NULL DEFAULT '{}'"),
        ("websites", "last_scanned_at", "TIMESTAMP"),
        ("security_events", "destination_ip", "TEXT NOT NULL DEFAULT ''"),
        ("security_events", "source_port", "INTEGER"),
        ("security_events", "destination_port", "INTEGER"),
        ("security_events", "protocol", "TEXT NOT NULL DEFAULT ''"),
        ("security_events", "direction", "TEXT NOT NULL DEFAULT 'inbound'"),
        ("security_events", "packet_count", "INTEGER NOT NULL DEFAULT 1"),
        ("security_events", "detection_status", "TEXT NOT NULL DEFAULT ''"),
        ("security_events", "enforcement_status", "TEXT NOT NULL DEFAULT ''"),
        ("security_events", "event_uuid", "TEXT NOT NULL DEFAULT ''"),
        ("security_events", "event_category", "TEXT NOT NULL DEFAULT ''"),
        ("security_events", "source_component", "TEXT NOT NULL DEFAULT ''"),
        ("security_events", "application", "TEXT NOT NULL DEFAULT ''"),
        ("security_events", "confidence", "REAL NOT NULL DEFAULT 0.0"),
        ("security_events", "bytes_transferred", "INTEGER NOT NULL DEFAULT 0"),
        ("security_events", "connection_state", "TEXT NOT NULL DEFAULT ''"),
        ("security_events", "evidence_json", "TEXT NOT NULL DEFAULT '{}'"),
        ("security_events", "incident_id", "INTEGER"),
    ]
    for table, col, col_def in migrations:
        try:
            with get_db(url) as db:
                if pg:
                    db.execute(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {col} {col_def}")
                else:
                    db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {col_def}")
        except Exception:
            pass

    indexes = [
        "CREATE INDEX IF NOT EXISTS idx_se_org_created ON security_events(org_id, created_at)",
        "CREATE INDEX IF NOT EXISTS idx_se_org_src_ip ON security_events(org_id, source_ip)",
        "CREATE INDEX IF NOT EXISTS idx_se_org_attack ON security_events(org_id, attack_type)",
        "CREATE INDEX IF NOT EXISTS idx_se_org_incident ON security_events(org_id, incident_id)",
        "CREATE INDEX IF NOT EXISTS idx_inc_org_status ON security_incidents(org_id, status)",
        "CREATE INDEX IF NOT EXISTS idx_audit_org_created ON audit_logs(org_id, created_at)",
        "CREATE INDEX IF NOT EXISTS idx_notif_org_created ON notifications(org_id, created_at)",
        "CREATE INDEX IF NOT EXISTS idx_dlp_sync_org_type ON dlp_sync_items(org_id, item_type, dlp_item_id)",
    ]
    for idx_sql in indexes:
        try:
            with get_db(url) as db:
                db.execute(idx_sql)
        except Exception:
            pass


DEFAULT_OWASP_CRS_RULES = [
    {
        "rule_code": "CRS-942100",
        "name": "SQL Injection Attack Detected (libinjection/keywords)",
        "category": "SQL Injection",
        "pattern": r"(?i)(\b(union\s+select|select\s+.*\s+from|insert\s+into|update\s+\w+\s+set|delete\s+from|drop\s+table|or\s+1\s*=\s*1)\b|'\s*or\s*['\"]?\w+['\"]?\s*=\s*['\"]?\w+|--\s|;\s*drop\b)",
        "target_field": "any",
        "severity": "critical",
        "description": "Detects common SQL injection payloads across query parameters, headers, and request body.",
    },
    {
        "rule_code": "CRS-941100",
        "name": "XSS Attack Detected via Script or Event Handler",
        "category": "XSS",
        "pattern": r"(?i)(<\s*script\b|javascript:|on(error|load|click|mouseover)\s*=|<\s*iframe\b|document\.cookie)",
        "target_field": "any",
        "severity": "high",
        "description": "Detects Cross-Site Scripting (XSS) tags, inline JavaScript URIs, and DOM event handlers.",
    },
    {
        "rule_code": "CRS-932100",
        "name": "Remote Code Execution / Command Injection",
        "category": "RCE",
        "pattern": r"(?i)(;\s*(cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|powershell)\b|\$\([^)]+\)|`[^`]+`|\|\|\s*(sh|bash|cmd))",
        "target_field": "any",
        "severity": "critical",
        "description": "Detects OS shell command injection and Remote Code Execution patterns.",
    },
    {
        "rule_code": "CRS-930100",
        "name": "Path Traversal / Local File Inclusion",
        "category": "Path Traversal",
        "pattern": r"(?i)(\.\./\.\./|\.\.\\\.\.\\|/etc/passwd|/etc/shadow|c:\\windows\\win\.ini)",
        "target_field": "any",
        "severity": "high",
        "description": "Detects directory traversal attempts targeting sensitive server files.",
    },
    {
        "rule_code": "CRS-920100",
        "name": "Suspicious HTTP Method or Scanner User-Agent",
        "category": "Suspicious HTTP",
        "pattern": r"(?i)\b(sqlmap|nikto|nmap|masscan|acunetix|dirbuster|gobuster|wfuzz)\b",
        "target_field": "headers",
        "severity": "medium",
        "description": "Detects automated vulnerability scanners and suspicious HTTP client signatures.",
    },
]


def ensure_org_defaults(db: DBWrapper, org_id: int) -> None:
    """Ensure default firewall config and OWASP CRS rules exist for an organization."""
    org_exists = db.fetchone("SELECT id FROM organizations WHERE id = ?", (org_id,))
    if not org_exists:
        return

    existing_cfg = db.fetchone("SELECT id FROM firewall_configs WHERE org_id = ?", (org_id,))
    if not existing_cfg:
        db.execute(
            """
            INSERT INTO firewall_configs (
                org_id, mode, rate_limit_requests, rate_limit_window_seconds,
                ip_block_duration_seconds, ip_allowlist_json, ip_blocklist_json,
                ml_sensitivity, auto_response_enabled
            ) VALUES (?, 'blocking', 60, 60, 300, '[]', '[]', 0.65, 1)
            """,
            (org_id,),
        )

    existing_wc = db.fetchone("SELECT id FROM web_control_policies WHERE org_id = ?", (org_id,))
    if not existing_wc:
        db.execute(
            """
            INSERT INTO web_control_policies (org_id) VALUES (?)
            """,
            (org_id,),
        )

    existing_rules = db.fetchone("SELECT id FROM firewall_rules WHERE org_id = ?", (org_id,))
    if not existing_rules:
        for rule in DEFAULT_OWASP_CRS_RULES:
            db.execute(
                """
                INSERT INTO firewall_rules (
                    org_id, rule_code, name, category, pattern, target_field,
                    severity, enabled, is_custom, description
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, ?)
                """,
                (
                    org_id,
                    rule["rule_code"],
                    rule["name"],
                    rule["category"],
                    rule["pattern"],
                    rule["target_field"],
                    rule["severity"],
                    rule["description"],
                ),
            )

    existing_unified = db.fetchone("SELECT id FROM unified_security_configs WHERE org_id = ?", (org_id,))
    if not existing_unified:
        db.execute(
            """
            INSERT INTO unified_security_configs (
                org_id, security_profile, offline_mode_enabled,
                ips_enabled, ips_sensitivity,
                vpn_enabled, vpn_subnet, vpn_require_mfa,
                dns_shield_enabled, dns_doh_enabled,
                dns_blocked_domains_json, app_protection_enabled, pricing_tier
            ) VALUES (?, 'essential', 1, 1, 'balanced', 1, '10.8.0.0/24', 1, 1, 1, '["malicious-c2.example","phish-login.test"]', 1, 'community')
            """,
            (org_id,),
        )

    existing_wc = db.fetchone("SELECT id FROM web_control_policies WHERE org_id = ?", (org_id,))
    if not existing_wc:
        db.execute(
            """
            INSERT INTO web_control_policies (org_id) VALUES (?)
            """,
            (org_id,),
        )

    existing_providers = db.fetchone("SELECT id FROM threat_intel_providers WHERE org_id = ?", (org_id,))
    if not existing_providers:
        for p_key, p_name, enabled in [
            ("local_evidence", "SentinelWAF Local Evidence & Blocklist", 1),
            ("abuseipdb", "AbuseIPDB External Reputation API (Optional)", 0),
            ("virustotal", "VirusTotal IP/Domain Intelligence (Optional)", 0),
        ]:
            db.execute(
                """
                INSERT INTO threat_intel_providers (org_id, provider_key, display_name, enabled, api_configured, config_json)
                VALUES (?, ?, ?, ?, ?, '{}')
                """,
                (org_id, p_key, p_name, enabled, 1 if p_key == "local_evidence" else 0),
            )

    existing_alert_rules = db.fetchone("SELECT id FROM alert_rules WHERE org_id = ?", (org_id,))
    if not existing_alert_rules:
        default_rules = [
            ("Critical Security Incident Alert", "incident_critical", "CRITICAL", "in_app", 300),
            ("High-Severity Attack Alert", "high_severity_event", "HIGH", "in_app", 300),
            ("Repeated Suspicious Activity Burst", "suspicious_burst", "MEDIUM", "in_app", 600),
            ("Firewall Policy Modification Alert", "policy_change", "LOW", "in_app", 60),
            ("Firewall Health Degradation Alert", "health_warning", "HIGH", "in_app", 600),
        ]
        for r_name, t_type, m_sev, chan, cd in default_rules:
            db.execute(
                """
                INSERT INTO alert_rules (org_id, rule_name, trigger_type, min_severity, channel, cooldown_seconds, enabled)
                VALUES (?, ?, ?, ?, ?, ?, 1)
                """,
                (org_id, r_name, t_type, m_sev, chan, cd),
            )


def seed_initial_events_if_empty(db: DBWrapper, org_id: int) -> None:
    """Seed one sample protected website and baseline traffic events for immediate dashboard visibility."""
    site = db.fetchone("SELECT id, domain FROM websites WHERE org_id = ?", (org_id,))
    if not site:
        site_id = db.insert_returning_id(
            """
            INSERT INTO websites (org_id, name, domain, origin_url, protection_enabled, status)
            VALUES (?, ?, ?, ?, 1, 'active')
            """,
            (org_id, "Demo Storefront", "shop.example.com", "https://origin-shop.example.com"),
        )
        domain = "shop.example.com"
    else:
        site_id = int(site["id"])
        domain = str(site["domain"])

    existing_event = db.fetchone("SELECT id FROM security_events WHERE org_id = ?", (org_id,))
    if not existing_event:
        sample_events = [
            ("198.51.100.14", "GET", "/products?id=12", "None", "low", 8.0, 0.08, "", "allowed", 0, "GET /products?id=12"),
            ("203.0.113.42", "GET", "/search?q=' OR '1'='1", "SQL Injection", "critical", 94.0, 0.91, "CRS-942100", "blocked", 0, "GET /search?q=' OR '1'='1"),
            ("192.0.2.88", "POST", "/comments", "XSS", "high", 84.0, 0.79, "CRS-941100", "blocked", 0, "POST /comments <script>alert(1)</script>"),
            ("198.51.100.99", "GET", "/api/ping?host=127.0.0.1;cat /etc/passwd", "RCE", "critical", 96.0, 0.95, "CRS-932100", "blocked", 0, "GET /api/ping?host=127.0.0.1;cat [REDACTED]"),
            ("198.51.100.15", "POST", "/checkout", "None", "low", 12.0, 0.11, "", "allowed", 0, "POST /checkout"),
        ]
        for row in sample_events:
            db.execute(
                """
                INSERT INTO security_events (
                    org_id, website_id, website_domain, source_ip, method, endpoint,
                    attack_type, risk_level, risk_score, ml_anomaly_score, matched_rule,
                    action_taken, false_positive_mitigated, sanitized_snippet
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (org_id, site_id, domain, *row),
            )

    existing_rec = db.fetchone("SELECT id FROM rule_recommendations WHERE org_id = ?", (org_id,))
    if not existing_rec:
        db.execute(
            """
            INSERT INTO rule_recommendations (
                org_id, title, recommendation_type, reason, proposed_payload_json, risk_score, status
            ) VALUES (?, ?, ?, ?, ?, ?, 'pending')
            """,
            (
                org_id,
                "Block recurring SQLi source IP 203.0.113.42",
                "block_ip",
                "Intelligent Threat Detection flagged repeated high-risk SQL Injection probes from 203.0.113.42.",
                json.dumps({"ip": "203.0.113.42"}),
                94.0,
            ),
        )
