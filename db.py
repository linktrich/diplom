import sqlite3
import json
from datetime import datetime

DB_PATH = 'metrics.db'

def _existing_columns(conn, table):
    cursor = conn.execute(f"PRAGMA table_info({table})")
    return {row[1] for row in cursor}

def _ensure_alerts_columns(conn):
    cols = _existing_columns(conn, 'alerts')
    additions = [
        ('source', "TEXT DEFAULT 'anomaly'"),
        ('state', "TEXT DEFAULT 'firing'"),
        ('severity', "TEXT"),
        ('rule_id', "INTEGER"),
        ('metric', "TEXT"),
        ('metric_value', "REAL"),
        ('threshold', "REAL"),
        ('started_at', "TIMESTAMP"),
        ('acknowledged_at', "TIMESTAMP"),
        ('resolved_at', "TIMESTAMP"),
    ]
    for name, ddl in additions:
        if name not in cols:
            conn.execute(f"ALTER TABLE alerts ADD COLUMN {name} {ddl}")

def get_db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA cache_size=-64000")
    conn.execute("PRAGMA temp_store=MEMORY")
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db_connection() as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                time TIMESTAMP NOT NULL,
                host TEXT NOT NULL,
                service TEXT NOT NULL,
                metric_name TEXT NOT NULL,
                metric_value REAL,
                tags TEXT,
                project TEXT
            )
        ''')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_metrics_time_host ON metrics(time, host)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_metrics_project ON metrics(project)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_metrics_name_time ON metrics(metric_name, time)')

        conn.execute('''
            CREATE TABLE IF NOT EXISTS snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                time TIMESTAMP NOT NULL,
                host TEXT NOT NULL,
                service TEXT NOT NULL,
                snapshot_type TEXT NOT NULL,
                data TEXT NOT NULL,
                project TEXT
            )
        ''')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_snapshots_time_host ON snapshots(time, host)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_snapshots_project ON snapshots(project)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_snapshots_type_time ON snapshots(snapshot_type, time)')

        conn.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                time TIMESTAMP NOT NULL,
                host TEXT NOT NULL,
                service TEXT,
                level TEXT,
                message TEXT
            )
        ''')
        _ensure_alerts_columns(conn)
        conn.execute('CREATE INDEX IF NOT EXISTS idx_alerts_state ON alerts(state)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_alerts_rule_host ON alerts(rule_id, host, state)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(time)')

        conn.execute('''
            CREATE TABLE IF NOT EXISTS alert_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                host_filter TEXT,
                service TEXT NOT NULL,
                metric TEXT NOT NULL,
                comparison TEXT NOT NULL,
                threshold REAL NOT NULL,
                duration_seconds INTEGER NOT NULL DEFAULT 60,
                severity TEXT NOT NULL DEFAULT 'warning',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_alert_rules_enabled ON alert_rules(enabled)')

def insert_metric(ts, host, service, metric_name, value, tags=None, project=None):
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        conn.execute(
            'INSERT INTO metrics (time, host, service, metric_name, metric_value, tags, project) VALUES (?, ?, ?, ?, ?, ?, ?)',
            (ts, host, service, metric_name, value, json.dumps(tags) if tags else None, project)
        )

def insert_snapshot(ts, host, service, snapshot_type, data, project=None):
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        conn.execute(
            'INSERT INTO snapshots (time, host, service, snapshot_type, data, project) VALUES (?, ?, ?, ?, ?, ?)',
            (ts, host, service, snapshot_type, json.dumps(data), project)
        )

def query_metrics(host, service, metric_name, start, end, limit=1000):
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute(
            '''SELECT time, metric_value FROM metrics
               WHERE host = ? AND service = ? AND metric_name = ?
               AND time BETWEEN ? AND ?
               ORDER BY time LIMIT ?''',
            (host, service, metric_name, start, end, limit)
        )
        return [dict(row) for row in cursor]

def query_metrics_aggregated(host, service, metric_name, start, end, interval='1m', limit=200):
    if interval == '1m':
        time_format = '%Y-%m-%d %H:%M:00'
    elif interval == '5m':
        time_format = '%Y-%m-%d %H:%M:00'
    elif interval == '1h':
        time_format = '%Y-%m-%d %H:00:00'
    else:
        time_format = '%Y-%m-%d %H:%M:00'
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute(f'''
            SELECT 
                strftime('{time_format}', time) as time_group,
                AVG(metric_value) as avg_value
            FROM metrics
            WHERE host = ? AND service = ? AND metric_name = ?
                AND time BETWEEN ? AND ?
            GROUP BY time_group
            ORDER BY time_group
            LIMIT ?
        ''', (host, service, metric_name, start, end, limit))
        return [{'time': row['time_group'], 'metric_value': row['avg_value']} for row in cursor]

def get_latest_snapshot(host, service, snapshot_type):
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute('''
            SELECT time, data, project FROM snapshots
            WHERE host = ? AND service = ? AND snapshot_type = ?
            ORDER BY time DESC LIMIT 1
        ''', (host, service, snapshot_type))
        row = cursor.fetchone()
        if row:
            return {
                'time': row['time'],
                'data': json.loads(row['data']),
                'project': row['project']
            }
        return None

def get_snapshots_timeline(host, service, snapshot_type, start, end, limit=50):
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute('''
            SELECT time, data, project FROM snapshots
            WHERE host=? AND service=? AND snapshot_type=?
                AND time BETWEEN ? AND ?
            ORDER BY time DESC
            LIMIT ?
        ''', (host, service, snapshot_type, start, end, limit))
        rows = []
        for row in cursor:
            rows.append({
                'time': row['time'],
                'data': json.loads(row['data']),
                'project': row['project']
            })
        return rows

def get_snapshot_timestamps(host, service, snapshot_type, start, end, limit=100):
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        cursor = conn.execute('''
            SELECT DISTINCT time FROM snapshots
            WHERE host=? AND service=? AND snapshot_type=?
                AND time BETWEEN ? AND ?
            ORDER BY time DESC
            LIMIT ?
        ''', (host, service, snapshot_type, start, end, limit))
        return [row[0] for row in cursor]

def insert_alert(ts, host, service, level, message,
                 source='anomaly', state='firing', severity=None,
                 rule_id=None, metric=None, metric_value=None,
                 threshold=None, started_at=None):
    if severity is None:
        severity = level
    if started_at is None:
        started_at = ts
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        cursor = conn.execute(
            '''INSERT INTO alerts (time, host, service, level, message,
                                   source, state, severity, rule_id,
                                   metric, metric_value, threshold, started_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
            (ts, host, service, level, message,
             source, state, severity, rule_id,
             metric, metric_value, threshold, started_at)
        )
        return cursor.lastrowid

def get_recent_alerts(limit=50):
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute(
            'SELECT * FROM alerts ORDER BY time DESC LIMIT ?',
            (limit,)
        )
        return [dict(row) for row in cursor]

def query_alerts(host=None, service=None, state=None, severity=None,
                 source=None, since=None, limit=200):
    sql = 'SELECT * FROM alerts WHERE 1=1'
    params = []
    if host:
        sql += ' AND host = ?'
        params.append(host)
    if service:
        sql += ' AND service = ?'
        params.append(service)
    if state:
        sql += ' AND state = ?'
        params.append(state)
    if severity:
        sql += ' AND severity = ?'
        params.append(severity)
    if source:
        sql += ' AND source = ?'
        params.append(source)
    if since:
        sql += ' AND time >= ?'
        params.append(since)
    sql += ' ORDER BY time DESC LIMIT ?'
    params.append(limit)
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute(sql, params)
        return [dict(row) for row in cursor]

def find_open_alert(rule_id, host):
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute(
            '''SELECT * FROM alerts
               WHERE rule_id = ? AND host = ? AND state IN ('firing', 'acknowledged')
               ORDER BY time DESC LIMIT 1''',
            (rule_id, host)
        )
        row = cursor.fetchone()
        return dict(row) if row else None

def acknowledge_alert(alert_id):
    now = datetime.now().isoformat()
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        cursor = conn.execute(
            '''UPDATE alerts
               SET state = 'acknowledged', acknowledged_at = ?
               WHERE id = ? AND state = 'firing' ''',
            (now, alert_id)
        )
        return cursor.rowcount > 0

def resolve_alert(alert_id):
    now = datetime.now().isoformat()
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        cursor = conn.execute(
            '''UPDATE alerts
               SET state = 'resolved', resolved_at = ?
               WHERE id = ? AND state IN ('firing', 'acknowledged')''',
            (now, alert_id)
        )
        return cursor.rowcount > 0

def count_active_alerts():
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        cursor = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE state = 'firing'"
        )
        return cursor.fetchone()[0]

VALID_COMPARISONS = ('>', '<', '>=', '<=', '==', '!=')

def list_rules(only_enabled=False):
    sql = 'SELECT * FROM alert_rules'
    if only_enabled:
        sql += ' WHERE enabled = 1'
    sql += ' ORDER BY id'
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute(sql)
        return [dict(row) for row in cursor]

def get_rule(rule_id):
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute('SELECT * FROM alert_rules WHERE id = ?', (rule_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

def create_rule(name, service, metric, comparison, threshold,
                duration_seconds=60, host_filter=None,
                severity='warning', enabled=True):
    if comparison not in VALID_COMPARISONS:
        raise ValueError(f'Invalid comparison: {comparison}')
    now = datetime.now().isoformat()
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        cursor = conn.execute(
            '''INSERT INTO alert_rules
               (name, host_filter, service, metric, comparison, threshold,
                duration_seconds, severity, enabled, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
            (name, host_filter, service, metric, comparison, threshold,
             int(duration_seconds), severity, 1 if enabled else 0, now, now)
        )
        return cursor.lastrowid

def update_rule(rule_id, **fields):
    if not fields:
        return False
    allowed = {'name', 'host_filter', 'service', 'metric', 'comparison',
               'threshold', 'duration_seconds', 'severity', 'enabled'}
    sets, params = [], []
    for k, v in fields.items():
        if k not in allowed:
            continue
        if k == 'comparison' and v not in VALID_COMPARISONS:
            raise ValueError(f'Invalid comparison: {v}')
        if k == 'enabled':
            v = 1 if v else 0
        sets.append(f'{k} = ?')
        params.append(v)
    if not sets:
        return False
    sets.append('updated_at = ?')
    params.append(datetime.now().isoformat())
    params.append(rule_id)
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        cursor = conn.execute(
            f'UPDATE alert_rules SET {", ".join(sets)} WHERE id = ?',
            params
        )
        return cursor.rowcount > 0

def delete_rule(rule_id):
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        cursor = conn.execute('DELETE FROM alert_rules WHERE id = ?', (rule_id,))
        return cursor.rowcount > 0

def toggle_rule(rule_id):
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute('SELECT enabled FROM alert_rules WHERE id = ?', (rule_id,))
        row = cursor.fetchone()
        if not row:
            return None
        new_val = 0 if row['enabled'] else 1
        conn.execute(
            'UPDATE alert_rules SET enabled = ?, updated_at = ? WHERE id = ?',
            (new_val, datetime.now().isoformat(), rule_id)
        )
        return bool(new_val)

def list_distinct_hosts():
    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        cursor = conn.execute('SELECT DISTINCT host FROM metrics')
        return [row[0] for row in cursor]