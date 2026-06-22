#!/usr/bin/env python3
import json
import os
import shutil
import sqlite3
import tempfile
import subprocess
import threading
import time
import socket
from collections import defaultdict
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, request, jsonify, render_template, send_file, after_this_request, redirect, url_for
import yaml
import db
import analytics
import alerts as alerts_engine
from apscheduler.schedulers.background import BackgroundScheduler
import pytz

try:
    from flask_caching import Cache
    cache_enabled = True
except ImportError:
    cache_enabled = False
    print("Flask-Caching не установлен, кэширование отключено")

def load_config():
    try:
        with open('config.yaml', 'r', encoding='utf-8') as f:
            cfg = yaml.safe_load(f)
            if cfg is None or 'server' not in cfg:
                print("config.yaml не содержит секцию server, используются настройки по умолчанию")
                return {
                    'server': {
                        'host': '0.0.0.0',
                        'port': 5000,
                        'debug': True,
                        'api_keys': ['default-key-123'],
                        'storage': {
                            'data_file': 'audit_data.json',
                            'max_records': 1000
                        }
                    }
                }
            return cfg
    except FileNotFoundError:
        print("config.yaml не найден, используются настройки по умолчанию")
        return {
            'server': {
                'host': '0.0.0.0',
                'port': 5000,
                'debug': True,
                'api_keys': ['default-key-123'],
                'storage': {
                    'data_file': 'audit_data.json',
                    'max_records': 1000
                }
            }
        }

config = load_config()
app = Flask(__name__)

AGENT_CONFIGS_DIR = os.path.join(app.root_path, 'agent_configs')
os.makedirs(AGENT_CONFIGS_DIR, exist_ok=True)

def get_time_range():
    at = request.args.get("at")
    start = request.args.get("start")
    end = request.args.get("end")
    if at:
        try:
            dt = datetime.fromisoformat(at.replace("Z",""))
            start_dt = dt - timedelta(minutes=1)
            end_dt = dt + timedelta(minutes=1)
            return start_dt.isoformat(), end_dt.isoformat()
        except Exception:
            pass
    if start and end:
        return start, end
    end_dt = datetime.now(pytz.UTC)
    start_dt = end_dt - timedelta(minutes=15)
    return start_dt.isoformat(), end_dt.isoformat()

if cache_enabled:
    cache = Cache(app, config={'CACHE_TYPE': 'SimpleCache', 'CACHE_DEFAULT_TIMEOUT': 30})

db.init_db()

API_KEYS = set(config['server']['api_keys'])
request_log = defaultdict(list)

def check_api_key(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not config['server'].get('security', {}).get('require_api_key', True):
            return f(*args, **kwargs)
        api_key = request.headers.get('X-API-Key')
        if not api_key or api_key not in API_KEYS:
            return jsonify({'error': 'Unauthorized'}), 401
        client_ip = request.remote_addr
        now = datetime.now()
        request_log[client_ip] = [t for t in request_log[client_ip] if now - t < timedelta(minutes=1)]
        max_req = config['server'].get('security', {}).get('max_requests_per_minute', 500)
        if len(request_log[client_ip]) >= max_req:
            return jsonify({'error': 'Too Many Requests'}), 429
        request_log[client_ip].append(now)
        return f(*args, **kwargs)
    return decorated

def get_project_for_host(host):
    return None

def get_project_from_snapshot_data(service, data):
    return None


def udp_discovery_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(('', 5001))
        print("[UDP] Сервер запущен на порту 5001")
    except OSError as e:
        print(f"[UDP] Не удалось запустить сервер на порту 5001: {e}. Продолжается работа без UDP discovery.")
        return
    while True:
        try:
            data, addr = sock.recvfrom(1024)
            if data == b'AUDIT_DISCOVER':
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    s.connect(('8.8.8.8', 80))
                    server_ip = s.getsockname()[0]
                    s.close()
                except:
                    server_ip = '127.0.0.1'
                sock.sendto(server_ip.encode(), addr)
                print(f"[UDP] Обнаружен запрос от {addr}, ответил IP {server_ip}")
        except Exception as e:
            print(f"[UDP] Ошибка: {e}")


host_status = defaultdict(bool)  

@app.route('/api/agent/status', methods=['POST'])
def receive_agent_status():
    data = request.json
    host = data.get('hostname')
    status = data.get('status') 
    if not host or not status:
        return jsonify({'error': 'Missing hostname or status'}), 400
    if status == 'online':
        host_status[host] = True
        print(f"[AGENT SIGNAL] {host} -> ONLINE")
    elif status == 'offline':
        host_status[host] = False
        print(f"[AGENT SIGNAL] {host} -> OFFLINE")
    else:
        return jsonify({'error': 'Invalid status'}), 400
    return jsonify({'status': 'ok'})

@app.route('/api/hosts/status')
def get_hosts_status():
    return jsonify(dict(host_status))

@app.route('/admin/agent-configs')
def admin_agent_configs():
    configs = []
    for filename in os.listdir(AGENT_CONFIGS_DIR):
        if filename.endswith('.yaml'):
            host = filename[:-5]
            config_path = os.path.join(AGENT_CONFIGS_DIR, filename)
            with open(config_path, 'r', encoding='utf-8') as f:
                cfg = yaml.safe_load(f)
            mtime = os.path.getmtime(config_path)
            updated_at = datetime.fromtimestamp(mtime).strftime('%Y-%m-%d %H:%M:%S')
            configs.append({'host': host, 'config': cfg, 'updated_at': updated_at})
    return render_template('admin_agent_configs.html', configs=configs)

@app.route('/admin/agent-configs/new/edit', methods=['GET', 'POST'])
def create_agent_config():
    if request.method == 'POST':
        host = request.form.get('hostname', '').strip()
        if not host:
            return "Hostname is required", 400
        config_path = os.path.join(AGENT_CONFIGS_DIR, f"{host}.yaml")
        config = {}
        config['server_url'] = request.form.get('server_url', 'http://localhost:5000')
        config['api_key'] = request.form.get('api_key', 'default-key-123')
        config['check_interval'] = int(request.form.get('check_interval', 60))
        config['checks'] = {
            'system': 'system' in request.form,
            'nginx': 'nginx' in request.form,
            'mysql': 'mysql' in request.form,
            'postgresql': 'postgresql' in request.form,
            'redis': 'redis' in request.form,
            'memcached': 'memcached' in request.form,
            'docker': 'docker' in request.form,
        }
        if config['checks']['mysql']:
            config['mysql'] = {
                'host': request.form.get('mysql_host', 'localhost'),
                'port': int(request.form.get('mysql_port', 3306)),
                'user': request.form.get('mysql_user', ''),
                'password': request.form.get('mysql_password', ''),
                'database': request.form.get('mysql_database', 'performance_schema'),
            }
        if config['checks']['postgresql']:
            config['postgresql'] = {
                'host': request.form.get('postgresql_host', 'localhost'),
                'port': int(request.form.get('postgresql_port', 5432)),
                'user': request.form.get('postgresql_user', ''),
                'password': request.form.get('postgresql_password', ''),
                'database': request.form.get('postgresql_database', 'postgres'),
            }
        if config['checks']['redis']:
            config['redis'] = {
                'host': request.form.get('redis_host', 'localhost'),
                'port': int(request.form.get('redis_port', 6379)),
                'password': request.form.get('redis_password') or None,
                'db': int(request.form.get('redis_db', 0)),
            }
        if config['checks']['memcached']:
            config['memcached'] = {
                'host': request.form.get('memcached_host', 'localhost'),
                'port': int(request.form.get('memcached_port', 11211)),
                'timeout': 5,
            }
        if config['checks']['nginx']:
            config['nginx'] = {
                'stub_status_url': request.form.get('nginx_stub_status_url', 'http://localhost/nginx_status'),
                'access_log': request.form.get('nginx_access_log', '/var/log/nginx/access.log'),
                'timeout': 3,
            }
        if config['checks']['docker']:
            config['docker'] = {
                'socket': request.form.get('docker_socket', 'unix://var/run/docker.sock'),
                'timeout': 5,
            }
        with open(config_path, 'w', encoding='utf-8') as f:
            yaml.dump(config, f, default_flow_style=False)
        return redirect(url_for('admin_agent_configs'))
    return render_template('agent_config_edit.html', host=None, config={})

@app.route('/admin/agent-configs/<host>/edit', methods=['GET', 'POST'])
def edit_agent_config(host):
    config_path = os.path.join(AGENT_CONFIGS_DIR, f"{host}.yaml")
    if request.method == 'POST':
        config = {}
        config['server_url'] = request.form.get('server_url', 'http://localhost:5000')
        config['api_key'] = request.form.get('api_key', 'default-key-123')
        config['check_interval'] = int(request.form.get('check_interval', 60))
        config['checks'] = {
            'system': 'system' in request.form,
            'nginx': 'nginx' in request.form,
            'mysql': 'mysql' in request.form,
            'postgresql': 'postgresql' in request.form,
            'redis': 'redis' in request.form,
            'memcached': 'memcached' in request.form,
            'docker': 'docker' in request.form,
        }
        if config['checks']['mysql']:
            config['mysql'] = {
                'host': request.form.get('mysql_host', 'localhost'),
                'port': int(request.form.get('mysql_port', 3306)),
                'user': request.form.get('mysql_user', ''),
                'password': request.form.get('mysql_password', ''),
                'database': request.form.get('mysql_database', 'performance_schema'),
            }
        if config['checks']['postgresql']:
            config['postgresql'] = {
                'host': request.form.get('postgresql_host', 'localhost'),
                'port': int(request.form.get('postgresql_port', 5432)),
                'user': request.form.get('postgresql_user', ''),
                'password': request.form.get('postgresql_password', ''),
                'database': request.form.get('postgresql_database', 'postgres'),
            }
        if config['checks']['redis']:
            config['redis'] = {
                'host': request.form.get('redis_host', 'localhost'),
                'port': int(request.form.get('redis_port', 6379)),
                'password': request.form.get('redis_password') or None,
                'db': int(request.form.get('redis_db', 0)),
            }
        if config['checks']['memcached']:
            config['memcached'] = {
                'host': request.form.get('memcached_host', 'localhost'),
                'port': int(request.form.get('memcached_port', 11211)),
                'timeout': 5,
            }
        if config['checks']['nginx']:
            config['nginx'] = {
                'stub_status_url': request.form.get('nginx_stub_status_url', 'http://localhost/nginx_status'),
                'access_log': request.form.get('nginx_access_log', '/var/log/nginx/access.log'),
                'timeout': 3,
            }
        if config['checks']['docker']:
            config['docker'] = {
                'socket': request.form.get('docker_socket', 'unix://var/run/docker.sock'),
                'timeout': 5,
            }
        with open(config_path, 'w', encoding='utf-8') as f:
            yaml.dump(config, f, default_flow_style=False)
        return redirect(url_for('admin_agent_configs'))
    if os.path.exists(config_path):
        with open(config_path, 'r', encoding='utf-8') as f:
            config = yaml.safe_load(f) or {}
    else:
        config = {}
    return render_template('agent_config_edit.html', host=host, config=config)

@app.route('/api/admin/agent-configs/<host>', methods=['GET'])
@check_api_key
def admin_get_agent_config(host):
    config_path = os.path.join(AGENT_CONFIGS_DIR, f"{host}.yaml")
    if not os.path.exists(config_path):
        return jsonify({})
    with open(config_path, 'r', encoding='utf-8') as f:
        cfg = yaml.safe_load(f)
    return jsonify(cfg)

@app.route('/api/admin/agent-configs/<host>', methods=['POST'])
@check_api_key
def admin_save_agent_config(host):
    data = request.get_json()
    if not data:
        return jsonify({'error': 'No data'}), 400
    config_path = os.path.join(AGENT_CONFIGS_DIR, f"{host}.yaml")
    with open(config_path, 'w', encoding='utf-8') as f:
        yaml.dump(data, f, default_flow_style=False)
    return jsonify({'status': 'ok'})

@app.route('/api/admin/agent-configs/<host>', methods=['DELETE'])
@check_api_key
def admin_delete_agent_config(host):
    config_path = os.path.join(AGENT_CONFIGS_DIR, f"{host}.yaml")
    if os.path.exists(config_path):
        os.remove(config_path)
    return jsonify({'status': 'ok'})

@app.route('/api/agent/config', methods=['GET'])
@check_api_key
def get_agent_config():
    host = request.headers.get('X-Hostname') or request.args.get('host')
    if not host:
        return jsonify({'error': 'Missing host header'}), 400
    config_path = os.path.join(AGENT_CONFIGS_DIR, f"{host}.yaml")
    if not os.path.exists(config_path):
        return jsonify({})
    with open(config_path, 'r', encoding='utf-8') as f:
        config_data = yaml.safe_load(f)
    return jsonify(config_data)

@app.route('/api/health', methods=['GET'])
def health():
    return jsonify({'status': 'healthy', 'time': datetime.now(pytz.UTC).isoformat()})

@app.route('/api/metrics', methods=['POST'])
@check_api_key
def receive_metrics():
    data = request.json
    if not data:
        return jsonify({'error': 'No data'}), 400
    ts = data.get('timestamp')
    host = data.get('hostname')
    if not ts or not host:
        return jsonify({'error': 'Missing timestamp/hostname'}), 400
    project = get_project_for_host(host)
    services = data.get('services', {})

    conn = sqlite3.connect(db.DB_PATH, timeout=60.0)
    conn.execute("PRAGMA busy_timeout = 60000")
    conn.execute("PRAGMA journal_mode=WAL")
    cursor = conn.cursor()

    for service_name, service_data in services.items():
        def save_numbers(obj, prefix=[]):
            for key, value in obj.items():
                if isinstance(value, dict):
                    save_numbers(value, prefix + [key])
                elif isinstance(value, (int, float)):
                    metric_name = '_'.join(prefix + [key])
                    cursor.execute(
                        "INSERT INTO metrics (time, host, service, metric_name, metric_value, tags, project) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (ts, host, service_name, metric_name, value, json.dumps({'agent': data.get('agent_id')}), project)
                    )
                elif isinstance(value, list) and all(isinstance(x, (int, float)) for x in value):
                    for idx, v in enumerate(value):
                        metric_name = '_'.join(prefix + [key, str(idx)])
                        cursor.execute(
                            "INSERT INTO metrics (time, host, service, metric_name, metric_value, tags, project) VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (ts, host, service_name, metric_name, v, json.dumps({'agent': data.get('agent_id')}), project)
                        )
        save_numbers(service_data, [service_name])

        if service_name == 'redis':
            redis_numerics = ['connected_clients', 'used_memory', 'total_commands_processed', 'keyspace_hits', 'keyspace_misses', 'hit_ratio']
            for key in redis_numerics:
                if key in service_data and isinstance(service_data[key], (int, float)):
                    cursor.execute(
                        "INSERT INTO metrics (time, host, service, metric_name, metric_value, tags, project) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (ts, host, service_name, key, service_data[key], json.dumps({'agent': data.get('agent_id')}), project)
                    )
                    print(f"Redis explicit metric: {key}={service_data[key]}")

        for key, value in service_data.items():
            if isinstance(value, (dict, list)) and not (isinstance(value, list) and all(isinstance(i, (int, float)) for i in value)):
                cursor.execute("INSERT INTO snapshots (time, host, service, snapshot_type, data, project) VALUES (?, ?, ?, ?, ?, ?)",
                               (ts, host, service_name, key, json.dumps(value), project))
                print(f"Snapshot saved: {service_name}/{key}")

        conn.commit()
    conn.close()
    return jsonify({'status': 'ok', 'received': len(services)})

@app.route('/api/snapshots/timeline/<host>/<service>/<snapshot_type>')
def get_snapshot_timeline(host, service, snapshot_type):
    start = request.args.get('start', '1970-01-01T00:00:00Z')
    end = request.args.get('end', datetime.now(pytz.UTC).isoformat() + 'Z')
    limit = request.args.get('limit', type=int, default=50)
    timestamps = db.get_snapshot_timestamps(host, service, snapshot_type, start, end, limit)
    if not timestamps:
        timestamps = db.get_snapshot_timestamps(host, service, snapshot_type, '1970-01-01T00:00:00Z', datetime.now(pytz.UTC).isoformat() + 'Z', 10)
    result = []
    for ts in timestamps:
        try:
            dt = datetime.fromisoformat(ts.replace('Z', ''))
            result.append({"ts": dt.timestamp(), "iso": ts if 'Z' in ts else ts + 'Z'})
        except:
            result.append({"ts": 0, "iso": ts})
    return jsonify({'timestamps': timestamps, 'timeline': result, 'count': len(timestamps)})

@app.route('/api/snapshots/<host>/<service>/<snapshot_type>')
def get_snapshot(host, service, snapshot_type):
    at = request.args.get("at")
    with db.get_db_connection() as conn:
        if at:
            at_clean = at.replace('Z', '')
            row = conn.execute("""
                SELECT time, data, project FROM snapshots
                WHERE host = ? AND service = ? AND snapshot_type = ?
                ORDER BY ABS(julianday(time) - julianday(?))
                LIMIT 1
            """, (host, service, snapshot_type, at_clean)).fetchone()
        else:
            row = conn.execute("""
                SELECT time, data, project FROM snapshots
                WHERE host = ? AND service = ? AND snapshot_type = ?
                ORDER BY time DESC LIMIT 1
            """, (host, service, snapshot_type)).fetchone()
        if not row:
            return jsonify({'error': 'No snapshot'}), 404
        try:
            return jsonify({'time': row['time'], 'data': json.loads(row['data']), 'project': row['project']})
        except Exception:
            return jsonify({'error': 'Invalid data format'}), 500

@app.route('/api/metrics/<host>/<service>/<metric>')
def get_metrics(host, service, metric):
    start = request.args.get('start')
    end = request.args.get('end')
    interval = request.args.get('interval')
    limit = request.args.get('limit', type=int, default=500)
    if not start or not end:
        return jsonify({'error': 'start and end required'}), 400
    if interval:
        data = db.query_metrics_aggregated(host, service, metric, start, end, interval, limit)
    else:
        data = db.query_metrics(host, service, metric, start, end, limit)
    return jsonify(data)

@app.route('/api/alerts')
def get_alerts():
    limit = int(request.args.get('limit', 50))
    host = request.args.get('host')
    service = request.args.get('service')
    state = request.args.get('state')
    severity = request.args.get('severity')
    source = request.args.get('source')
    since = request.args.get('since')
    if any((host, service, state, severity, source, since)):
        return jsonify(db.query_alerts(
            host=host, service=service, state=state,
            severity=severity, source=source, since=since, limit=limit))
    return jsonify(db.get_recent_alerts(limit))

@app.route('/api/alerts/report', methods=['POST'])
@check_api_key
def report_alert():
    data = request.json
    if not data:
        return jsonify({'error': 'No data'}), 400
    ts = data.get('time') or datetime.now(pytz.UTC).isoformat()
    host = data.get('host')
    service = data.get('service')
    level = data.get('level', 'warning')
    message = data.get('message')
    if not host or not message:
        return jsonify({'error': 'Missing host or message'}), 400
    db.insert_alert(
        ts, host, service, level, message,
        source=data.get('source', 'agent'), state=data.get('state', 'firing'),
        severity=data.get('severity', level), metric=data.get('metric'),
        metric_value=data.get('metric_value'))
    return jsonify({'status': 'ok'})

@app.route('/api/alerts/active')
def get_active_alerts():
    limit = int(request.args.get('limit', 10))
    items = db.query_alerts(state='firing', limit=limit)
    return jsonify({'count': db.count_active_alerts(), 'items': items})

@app.route('/api/alerts/<int:alert_id>/ack', methods=['POST'])
def ack_alert(alert_id):
    if db.acknowledge_alert(alert_id):
        return jsonify({'status': 'ok'})
    return jsonify({'error': 'not found or not firing'}), 404

@app.route('/api/alert-rules', methods=['GET'])
def list_alert_rules():
    return jsonify(db.list_rules())

@app.route('/api/alert-rules', methods=['POST'])
def create_alert_rule():
    data = request.get_json(silent=True) or {}
    required = ('name', 'service', 'metric', 'comparison', 'threshold')
    missing = [k for k in required if data.get(k) in (None, '')]
    if missing:
        return jsonify({'error': f'Missing fields: {missing}'}), 400
    try:
        rule_id = db.create_rule(
            name=data['name'], service=data['service'], metric=data['metric'],
            comparison=data['comparison'], threshold=float(data['threshold']),
            duration_seconds=int(data.get('duration_seconds', 60)),
            host_filter=data.get('host_filter') or None, severity=data.get('severity', 'warning'),
            enabled=bool(data.get('enabled', True)))
    except (ValueError, TypeError) as e:
        return jsonify({'error': str(e)}), 400
    return jsonify(db.get_rule(rule_id)), 201

@app.route('/api/alert-rules/<int:rule_id>', methods=['GET'])
def get_alert_rule(rule_id):
    rule = db.get_rule(rule_id)
    if rule:
        return jsonify(rule)
    return jsonify({'error': 'not found'}), 404

@app.route('/api/alert-rules/<int:rule_id>', methods=['PUT'])
def update_alert_rule(rule_id):
    data = request.get_json(silent=True) or {}
    if not db.get_rule(rule_id):
        return jsonify({'error': 'not found'}), 404
    fields = {}
    for k in ('name', 'host_filter', 'service', 'metric', 'comparison', 'severity', 'enabled'):
        if k in data:
            fields[k] = data[k] if data[k] != '' else None
    if 'threshold' in data:
        fields['threshold'] = float(data['threshold'])
    if 'duration_seconds' in data:
        fields['duration_seconds'] = int(data['duration_seconds'])
    try:
        db.update_rule(rule_id, **fields)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    return jsonify(db.get_rule(rule_id))

@app.route('/api/alert-rules/<int:rule_id>', methods=['DELETE'])
def delete_alert_rule(rule_id):
    if db.delete_rule(rule_id):
        return jsonify({'status': 'ok'})
    return jsonify({'error': 'not found'}), 404

@app.route('/api/alert-rules/<int:rule_id>/toggle', methods=['POST'])
def toggle_alert_rule(rule_id):
    new_state = db.toggle_rule(rule_id)
    if new_state is None:
        return jsonify({'error': 'not found'}), 404
    return jsonify({'enabled': new_state})

@app.route('/api/servers')
def list_servers_api():
    with sqlite3.connect(db.DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute('SELECT host, MAX(time) as last_seen FROM metrics GROUP BY host ORDER BY last_seen DESC')
        servers = {}
        for row in cursor:
            servers[row['host']] = {'last_seen': row['last_seen']}
    return jsonify({'servers': servers})

@app.route('/api/forecasts/disk')
def get_disk_forecasts():
    with sqlite3.connect(db.DB_PATH) as conn:
        cursor = conn.execute('SELECT DISTINCT host FROM metrics')
        hosts = [row[0] for row in cursor]
    result = {}
    for host in hosts:
        forecast = analytics.forecast_disk_usage(host, days_history=30, days_forecast=7)
        if forecast:
            result[host] = forecast
    return jsonify(result)

@app.route('/api/forecasts/all')
def get_all_forecasts():
    days_history = request.args.get('days_history', 14, type=int)
    days_forecast = request.args.get('days_forecast', 7, type=int)
    with sqlite3.connect(db.DB_PATH) as conn:
        cursor = conn.execute('SELECT DISTINCT host FROM metrics')
        hosts = [row[0] for row in cursor]
    result = {}
    for host in hosts:
        fc = analytics.forecast_all(host, days_history=days_history, days_forecast=days_forecast)
        if fc:
            result[host] = fc
    return jsonify(result)

@app.route('/api/forecasts/inodes')
def get_inode_forecasts():
    with sqlite3.connect(db.DB_PATH) as conn:
        cursor = conn.execute('SELECT DISTINCT host FROM metrics')
        hosts = [row[0] for row in cursor]
    result = {}
    for host in hosts:
        fc = analytics.forecast_inode_usage(host, days_history=30, days_forecast=7)
        if fc:
            result[host] = fc
    return jsonify(result)

@app.route('/api/forecasts/connections/<service>')
def get_connection_forecasts(service):
    days_h = request.args.get('days_history', 7, type=int)
    days_f = request.args.get('days_forecast', 3, type=int)
    with sqlite3.connect(db.DB_PATH) as conn:
        cursor = conn.execute('SELECT DISTINCT host FROM metrics')
        hosts = [row[0] for row in cursor]
    result = {}
    for host in hosts:
        fc = analytics.forecast_connections(host, service, days_h, days_f)
        if fc:
            result[host] = fc
    return jsonify(result)

@app.route('/api/slo')
def get_slo():
    window = request.args.get('window_hours', 24, type=int)
    target = request.args.get('slo_target', 99.9, type=float)
    return jsonify(analytics.compute_sli_slo_all_hosts(window, target))

@app.route('/api/slo/<host>')
def get_slo_host(host):
    window = request.args.get('window_hours', 24, type=int)
    target = request.args.get('slo_target', 99.9, type=float)
    result = analytics.compute_sli_slo(host, window, target)
    if result:
        return jsonify(result)
    return jsonify({'error': 'No data'}), 404

@app.route('/api/analytics/service/<host>/<service>')
def get_service_analytics(host, service):
    at_param = request.args.get('at')
    start, end = get_time_range()
    if at_param:
        with db.get_db_connection() as conn:
            rows = conn.execute("""
                SELECT metric_name, metric_value, time
                FROM metrics
                WHERE host = ? AND service = ? AND time BETWEEN ? AND ?
                ORDER BY time DESC
            """, (host, service, start, end)).fetchall()
        result = {}
        for r in rows:
            result.setdefault(r["metric_name"], []).append({"time": r["time"], "value": r["metric_value"]})
        return jsonify(result)
    wh = request.args.get('window_hours_slo', 24, type=int)
    st = request.args.get('slo_target', 99.9, type=float)
    iw = request.args.get('incident_window_minutes', 120, type=int)
    dh = request.args.get('days_history_fc', 14, type=int)
    df = request.args.get('days_forecast_fc', 7, type=int)
    lim = request.args.get('alerts_limit', 15, type=int)
    try:
        bundle = analytics.service_analytics_bundle(
            host, service, window_hours_slo=wh, slo_target=st,
            incident_window_minutes=iw, days_history_fc=dh, days_forecast_fc=df, alerts_limit=lim)
        return jsonify(bundle)
    except Exception as e:
        import traceback
        print(f"Analytics Bundle Error: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500

@app.route('/api/incidents')
def get_incidents():
    window = request.args.get('window_minutes', 120, type=int)
    since = (datetime.now() - timedelta(minutes=window)).isoformat()
    alerts = db.query_alerts(since=since, limit=1000)  
    groups = {}
    for a in alerts:
        key = (a['host'], a.get('service'), a.get('metric'))
        if key not in groups:
            groups[key] = {
                'host': a['host'],
                'service': a.get('service'),
                'metric': a.get('metric'),
                'incidents': []
            }
        inc = {
            'start': a['time'],
            'end': a['time'],
            'duration_min': 0,
            'peak_value': a.get('metric_value'),
            'threshold': a.get('threshold'),
            'severity': a.get('severity'),
            'message': a.get('message'),
            'source': a.get('source'),
            'open': a['state'] == 'firing'
        }
        groups[key]['incidents'].append(inc)
    return jsonify(list(groups.values()))

@app.route('/api/incidents/<host>/<service>/<metric>')
def get_incidents_detail(host, service, metric):
    window = request.args.get('window_minutes', 120, type=int)
    threshold = request.args.get('threshold', None, type=float)
    kw = {}
    if threshold is not None:
        kw['threshold_value'] = threshold
    return jsonify(analytics.detect_incidents(host, service, metric, window_minutes=window, **kw))

@app.route('/api/correlations')
def get_correlations():
    window_hours = request.args.get('window_hours', 24, type=int)
    bucket_minutes = request.args.get('bucket_minutes', 5, type=int)
    try:
        result = analytics.correlate_anomalies(window_hours, bucket_minutes)
        return jsonify(result)
    except Exception as e:
        print(f"Ошибка в /api/correlations: {e}")
        import traceback
        traceback.print_exc()
        return jsonify([])   

@app.route('/api/analytics/errors-correlations/<host>')
def get_errors_correlations(host):
    window = request.args.get('window_hours', 24, type=int)
    return jsonify(analytics.correlate_errors_with_annotations(host, window))

@app.route('/api/analytics/forecast/app/<host>/<service>/<metric>')
def get_app_forecast(host, service, metric):
    dh = request.args.get('days_history', 14, type=int)
    df = request.args.get('days_forecast', 7, type=int)
    return jsonify(analytics.forecast_app_resource_usage(host, service, metric, dh, df))

@app.route('/api/projects/metrics/<project>/<metric>')
def project_metrics(project, metric):
    start = request.args.get('start')
    end = request.args.get('end')
    if not start or not end:
        return jsonify({'error': 'start and end required'}), 400
    with sqlite3.connect(db.DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute('''
            SELECT time, AVG(metric_value) as avg_value
            FROM metrics
            WHERE project = ? AND metric_name = ? AND time BETWEEN ? AND ?
            GROUP BY time
            ORDER BY time
        ''', (project, metric, start, end))
        return jsonify([dict(row) for row in cursor])

@app.route('/download/agent')
def download_agent():
    archive_path = os.path.join(app.root_path, 'audit-agent-linux.tar.gz')
    if os.path.exists(archive_path):
        return send_file(archive_path, as_attachment=True, download_name='audit-agent-linux.tar.gz')
    return "Archive not found", 404

@app.route('/download/stress')
def download_stress():
    stress_dir = os.path.join(app.root_path, 'audit_stress')
    if not os.path.isdir(stress_dir):
        return "Stress package directory not found", 404
    tmpdir = tempfile.mkdtemp(prefix='audit_stress_dl_')
    zip_base = os.path.join(tmpdir, 'audit-stress')
    try:
        archive_path = shutil.make_archive(zip_base, 'zip', root_dir=stress_dir)
    except OSError:
        shutil.rmtree(tmpdir, ignore_errors=True)
        return "Could not build archive", 500
    @after_this_request
    def _cleanup(resp):
        try:
            os.unlink(archive_path)
            shutil.rmtree(tmpdir, ignore_errors=True)
        except OSError:
            pass
        return resp
    return send_file(archive_path, as_attachment=True, download_name='audit-stress.zip', mimetype='application/zip')

@app.route('/')
def dashboard():
    return render_template('dashboard.html')

@app.route('/server/<hostname>')
def server_detail(hostname):
    return render_template('server_detail.html', host=hostname)

@app.route('/server/<hostname>/nginx')
def server_nginx(hostname):
    return render_template('server_nginx.html', host=hostname, analytics_service='nginx')

@app.route('/server/<hostname>/mysql')
def server_mysql(hostname):
    return render_template('server_mysql.html', host=hostname, analytics_service='mysql')

@app.route('/server/<hostname>/postgresql')
def server_postgresql(hostname):
    return render_template('server_postgresql.html', host=hostname, analytics_service='postgresql')

@app.route('/server/<hostname>/redis')
def server_redis(hostname):
    return render_template('server_redis.html', host=hostname, analytics_service='redis')

@app.route('/server/<hostname>/memcached')
def server_memcached(hostname):
    return render_template('server_memcached.html', host=hostname, analytics_service='memcached')

@app.route('/server/<hostname>/docker')
def server_docker(hostname):
    return render_template('server_docker.html', host=hostname, analytics_service='docker')

@app.route('/server/<hostname>/analytics')
def server_analytics(hostname):
    return render_template('analytics.html', host=hostname)

@app.route('/analytics')
def analytics_page():
    return render_template('analytics.html', host=None)

@app.route('/alerts')
def alerts_page():
    return render_template('alerts.html')

@app.route('/alerts/rules')
def alert_rules_page():
    return render_template('alert_rules.html')

def run_analytics():
    try:
        with sqlite3.connect(db.DB_PATH) as conn:
            cursor = conn.execute('SELECT DISTINCT host FROM metrics UNION SELECT DISTINCT host FROM snapshots')
            hosts = [row[0] for row in cursor]
        for host in hosts:
            analytics.detect_anomalies(host, 'system', 'cpu_percent_avg')
            analytics.detect_anomalies(host, 'system', 'memory_percent')
            analytics.detect_anomalies(host, 'nginx', 'nginx_requests_per_sec')
            analytics.detect_anomalies(host, 'mysql', 'mysql_active_connections')
    except Exception as e:
        print(f"Background analytics error: {e}")

_alerts_cfg = (config.get('alerts') or {}) if isinstance(config, dict) else {}
_alerts_interval = int(_alerts_cfg.get('evaluation_interval_seconds', 60) or 60)
scheduler = BackgroundScheduler()
scheduler.add_job(run_analytics, 'interval', minutes=5)
scheduler.add_job(alerts_engine.evaluate_rules, 'interval', seconds=_alerts_interval,
                  id='evaluate_alert_rules', max_instances=1, coalesce=True)
scheduler.start()

@app.route('/api/service_health/<host>')
def service_health(host):
    import sqlite3
    from datetime import datetime, timedelta
    import pytz

    now = datetime.now(pytz.UTC)
    last_2min = now - timedelta(minutes=2)

    services_config = {
        'system': {
            'metrics': [
                ('system_cpu_percent_avg', 70, 90),
                ('system_memory_percent', 85, 95)
            ],
            'critical_if_any': False
        },
        'nginx': {
            'metrics': [
                ('nginx_requests_per_sec', 0, None),
                ('nginx_errors_5xx_total', 0, 10)
            ],
            'critical_if_any': False
        },
        'mysql': {
            'metrics': [
                ('mysql_active_connections', 100, 200)
            ],
            'critical_if_any': False
        },
        'postgresql': {
            'metrics': [
                ('postgresql_active_connections', 50, 100)
            ],
            'critical_if_any': False
        },
        'redis': {
            'metrics': [
                ('redis_connected_clients', 100, 200)
            ],
            'critical_if_any': False
        },
        'memcached': {
            'metrics': [
                ('memcached_curr_connections', 50, 100)
            ],
            'critical_if_any': False
        },
        'docker': {
            'metrics': [
                ('docker_containers_running', 0, None)
            ],
            'critical_if_any': False
        }
    }

    result = {}
    with sqlite3.connect(db.DB_PATH) as conn:
        for service, cfg in services_config.items():
            service_status = 'unknown'
            details = {}
            try:
                cursor = conn.execute("""
                    SELECT metric_name, metric_value, time
                    FROM metrics
                    WHERE host = ? AND service = ? AND time > ?
                    ORDER BY time DESC
                    LIMIT 100
                """, (host, service, last_2min.isoformat()))
                rows = cursor.fetchall()
                if not rows:
                    service_status = 'offline'
                else:
                    metrics_dict = {}
                    for row in rows:
                        m_name = row[0]
                        m_val = row[1]
                        if m_name not in metrics_dict:
                            metrics_dict[m_name] = m_val
                    # Проверяем пороги
                    status = 'ok'
                    for m_name, warn, crit in cfg['metrics']:
                        if m_name in metrics_dict:
                            val = metrics_dict[m_name]
                            details[m_name] = val
                            if crit and val >= crit:
                                status = 'critical'
                            elif warn and val >= warn and status != 'critical':
                                status = 'warning'
                    service_status = status
            except Exception as e:
                service_status = 'error'
                details['error'] = str(e)
            result[service] = {'status': service_status, 'details': details}
    return jsonify(result)

def calculate_health_score_from_metrics(metrics_dict):
    score = 100.0
    # CPU
    if 'system_cpu_percent_avg' in metrics_dict:
        cpu = metrics_dict['system_cpu_percent_avg']
        if cpu > 90: score -= 40
        elif cpu > 70: score -= 20
        elif cpu > 50: score -= 10
    # Memory
    if 'system_memory_percent' in metrics_dict:
        mem = metrics_dict['system_memory_percent']
        if mem > 95: score -= 40
        elif mem > 85: score -= 20
        elif mem > 70: score -= 10
    # Nginx errors 5xx
    if 'nginx_errors_5xx_total' in metrics_dict:
        err = metrics_dict['nginx_errors_5xx_total']
        if err > 10: score -= 30
        elif err > 0: score -= 10
    # Active connections for databases
    for conn_metric in ['mysql_active_connections', 'postgresql_active_connections', 'redis_connected_clients']:
        if conn_metric in metrics_dict:
            val = metrics_dict[conn_metric]
            if val > 200: score -= 30
            elif val > 100: score -= 15
            elif val > 50: score -= 5
    # Swap usage
    if 'system_swap_percent' in metrics_dict:
        swap = metrics_dict['system_swap_percent']
        if swap > 50: score -= 20
        elif swap > 25: score -= 10
    # Clamp to 0-100
    return max(0, min(100, round(score)))

@app.route('/api/health_history/<host>')
def health_history(host):
    import sqlite3
    from datetime import datetime, timedelta
    import pytz

    end = datetime.now(pytz.UTC)
    start = end - timedelta(hours=6)
    with sqlite3.connect(db.DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute("""
            SELECT time, host, service, metric_name, metric_value
            FROM metrics
            WHERE host = ? AND time >= ? AND time <= ?
            ORDER BY time ASC
        """, (host, start.isoformat(), end.isoformat()))
        rows = cursor.fetchall()
    
    from collections import defaultdict
    buckets = defaultdict(dict)
    for row in rows:
        t = datetime.fromisoformat(row['time'])
        bucket_key = t.replace(minute=(t.minute // 5) * 5, second=0, microsecond=0)
        metrics_dict = buckets[bucket_key]
        metrics_dict[row['metric_name']] = row['metric_value']
    
    history = []
    for ts in sorted(buckets.keys()):
        metrics = buckets[ts]
        score = calculate_health_score_from_metrics(metrics)
        history.append({
            'time': ts.isoformat(),
            'health_score': score
        })
    
    return jsonify(history)

@app.route('/api/service_multi_history/<host>/<service>')
def service_multi_history(host, service):
    import sqlite3
    from datetime import datetime, timedelta
    import pytz
    from collections import defaultdict

    metrics_map = {
    'system': [
        'system_cpu_percent_avg',
        'system_memory_percent',
        'system_swap_percent',
        'system_network_bytes_sent',
        'system_network_bytes_recv',
        'system_disk_read_bytes',
        'system_disk_write_bytes'
    ],
    'nginx': [
        'nginx_requests_per_sec',
        'nginx_errors_5xx_total',
        'nginx_active_connections'
    ],
    'mysql': [
        'mysql_active_connections',
        'mysql_queries_total',
        'mysql_slow_queries_total'
    ],
    'postgresql': [
        'postgresql_active_connections',
        'postgresql_total_transactions',
        'postgresql_dead_tuples'
    ],
    'redis': [
        'redis_connected_clients',
        'redis_total_commands_processed',
        'redis_hit_ratio'
    ],
    'memcached': [
        'memcached_curr_connections',
        'memcached_cmd_get',
        'memcached_hit_ratio'
    ],
    'docker': [
        'docker_containers_running'
    ]
}
    metric_names = metrics_map.get(service, [])
    if not metric_names:
        return jsonify({})

    end = datetime.now(pytz.UTC)
    start = end - timedelta(hours=6)
    with sqlite3.connect(db.DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        placeholders = ','.join(['?'] * len(metric_names))
        cursor = conn.execute(f"""
            SELECT time, metric_name, metric_value
            FROM metrics
            WHERE host = ? AND service = ? AND metric_name IN ({placeholders})
                AND time BETWEEN ? AND ?
            ORDER BY time ASC
        """, (host, service, *metric_names, start.isoformat(), end.isoformat()))
        rows = cursor.fetchall()

    from collections import defaultdict
    buckets_by_metric = {m: defaultdict(list) for m in metric_names}
    for row in rows:
        t = datetime.fromisoformat(row['time'])
        bucket = t.replace(minute=(t.minute // 5) * 5, second=0, microsecond=0)
        buckets_by_metric[row['metric_name']][bucket].append(row['metric_value'])

    result = {}
    for metric, buckets in buckets_by_metric.items():
        series = []
        for ts in sorted(buckets.keys()):
            avg_val = sum(buckets[ts]) / len(buckets[ts])
            series.append({'time': ts.isoformat(), 'value': round(avg_val, 2)})
        result[metric] = series
    return jsonify(result)

@app.route('/api/active_services/<host>')
def active_services(host):
    with sqlite3.connect(db.DB_PATH) as conn:
        cursor = conn.execute("SELECT DISTINCT service FROM metrics WHERE host = ? UNION SELECT DISTINCT service FROM snapshots WHERE host = ?", (host, host))
        services = [row[0] for row in cursor.fetchall()]
    order = ['system', 'nginx', 'mysql', 'postgresql', 'redis', 'memcached', 'docker']
    ordered = [s for s in order if s in services] + [s for s in services if s not in order]
    return jsonify(ordered)

@app.route('/api/docker_snapshot/<host>')
def docker_snapshot(host):
    with sqlite3.connect(db.DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute("""
            SELECT data FROM snapshots
            WHERE host = ? AND service = 'docker' AND snapshot_type = 'containers'
            ORDER BY time DESC LIMIT 1
        """, (host,))
        row = cursor.fetchone()
        if row:
            containers = json.loads(row['data'])
        else:
            containers = []
        cursor = conn.execute("""
            SELECT data FROM snapshots
            WHERE host = ? AND service = 'docker' AND snapshot_type = 'images'
            ORDER BY time DESC LIMIT 1
        """, (host,))
        row_images = cursor.fetchone()
        images = json.loads(row_images['data']) if row_images else []
        return jsonify({'containers': containers, 'images': images})
    
    

if __name__ == '__main__':
    threading.Thread(target=udp_discovery_server, daemon=True).start()
    host = config['server'].get('host', '0.0.0.0')
    port = config['server'].get('port', 5000)
    debug = config['server'].get('debug', False)
    print("="*60)
    print("Server")
    print("="*60)
    print(f"HTTP: http://{host}:{port}")
    print(f"DB: {db.DB_PATH}")
    print(f"Cache: {'enabled' if cache_enabled else 'disabled'}")
    print("="*60)
    app.run(host=host, port=port, debug=debug)