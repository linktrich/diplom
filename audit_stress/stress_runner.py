#!/usr/bin/env python3
import os
import time
import multiprocessing
import threading
import random
import string
import socket
import requests
from datetime import datetime
from flask import Flask, render_template_string, request, jsonify

app = Flask(__name__)

stress_state = {
    "cpu": False, "mem": False, "swap": False, "net": False, "io": False,
    "nginx": False, "mysql": False, "postgresql": False,
    "redis": False, "memcached": False, "docker": False,
    "incidents": False
}

HTML_TEMPLATE = r"""
<!DOCTYPE html>
<html>
<head>
    <title>Audit Stress Suite — Real Load</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <style>
        body { background: #111; color: #ccc; padding: 20px; }
        .card { background: #1e1e24; border: 1px solid #333; margin-bottom: 12px; }
        .card-header { background: #25252d; border-bottom:1px solid #333; font-weight:bold; color:#fff; }
        .on  { color:#0f0; font-weight:bold; }
        .off { color:#f44; font-weight:bold; }
        .btn-xs { padding: 2px 8px; font-size: 0.7rem; }
        h5.section { border-left: 3px solid #0d6efd; padding-left: 10px; margin: 15px 0 10px; color:#fff; }
    </style>
</head>
<body>
<div class="container-fluid">
    <h1 class="mb-4 text-center text-info">Stress Test</h1>
    <p class="text-center text-muted mb-4"></p>

    <div class="row">
        <div class="col-md-4">
            <h5 class="section">🖥 System Resources</h5>
            <div class="card"><div class="card-header">CPU</div><div class="card-body"><p>Status: <span id="s-cpu" class="off">OFF</span></p><button class="btn btn-success btn-xs" onclick="t('cpu','on')">▶ Start</button> <button class="btn btn-danger btn-xs" onclick="t('cpu','off')">■ Stop</button></div></div>
            <div class="card"><div class="card-header">RAM</div><div class="card-body"><p>Status: <span id="s-mem" class="off">OFF</span></p><button class="btn btn-success btn-xs" onclick="t('mem','on')">▶ Start</button> <button class="btn btn-danger btn-xs" onclick="t('mem','off')">■ Stop</button></div></div>
            <div class="card"><div class="card-header">SWAP</div><div class="card-body"><p>Status: <span id="s-swap" class="off">OFF</span></p><button class="btn btn-success btn-xs" onclick="t('swap','on')">▶ Start</button> <button class="btn btn-danger btn-xs" onclick="t('swap','off')">■ Stop</button></div></div>
            <div class="card"><div class="card-header">Network</div><div class="card-body"><p>Status: <span id="s-net" class="off">OFF</span></p><button class="btn btn-success btn-xs" onclick="t('net','on')">▶ Start</button> <button class="btn btn-danger btn-xs" onclick="t('net','off')">■ Stop</button></div></div>
            <div class="card"><div class="card-header">Disk I/O</div><div class="card-body"><p>Status: <span id="s-io" class="off">OFF</span></p><button class="btn btn-success btn-xs" onclick="t('io','on')">▶ Start</button> <button class="btn btn-danger btn-xs" onclick="t('io','off')">■ Stop</button></div></div>
        </div>
        <div class="col-md-4">
            <h5 class="section">🌐 Nginx</h5>
            <div class="card"><div class="card-header">Nginx HTTP requests (including 4xx/5xx)</div><div class="card-body"><p>Status: <span id="s-nginx" class="off">OFF</span></p><button class="btn btn-success btn-xs" onclick="t('nginx','on')">▶ Start</button> <button class="btn btn-danger btn-xs" onclick="t('nginx','off')">■ Stop</button></div></div>
            <h5 class="section">🐳 Docker</h5>
            <div class="card"><div class="card-header">Docker containers (spawn/stop)</div><div class="card-body"><p>Status: <span id="s-docker" class="off">OFF</span></p><button class="btn btn-success btn-xs" onclick="t('docker','on')">▶ Start</button> <button class="btn btn-danger btn-xs" onclick="t('docker','off')">■ Stop</button></div></div>
            <h5 class="section">🚨 Incidents</h5>
            <div class="card"><div class="card-header">Simulate incidents (alerts)</div><div class="card-body"><p>Status: <span id="s-incidents" class="off">OFF</span></p><button class="btn btn-success btn-xs" onclick="t('incidents','on')">▶ Start</button> <button class="btn btn-danger btn-xs" onclick="t('incidents','off')">■ Stop</button></div></div>
        </div>
        <div class="col-md-4">
            <h5 class="section">🗄 MySQL</h5>
            <div class="card"><div class="card-header">MySQL queries</div><div class="card-body"><p>Status: <span id="s-mysql" class="off">OFF</span></p><button class="btn btn-success btn-xs" onclick="t('mysql','on')">▶ Start</button> <button class="btn btn-danger btn-xs" onclick="t('mysql','off')">■ Stop</button></div></div>
            <h5 class="section">🗄 PostgreSQL</h5>
            <div class="card"><div class="card-header">PostgreSQL queries</div><div class="card-body"><p>Status: <span id="s-postgresql" class="off">OFF</span></p><button class="btn btn-success btn-xs" onclick="t('postgresql','on')">▶ Start</button> <button class="btn btn-danger btn-xs" onclick="t('postgresql','off')">■ Stop</button></div></div>
            <h5 class="section">📦 Redis</h5>
            <div class="card"><div class="card-header">Redis commands</div><div class="card-body"><p>Status: <span id="s-redis" class="off">OFF</span></p><button class="btn btn-success btn-xs" onclick="t('redis','on')">▶ Start</button> <button class="btn btn-danger btn-xs" onclick="t('redis','off')">■ Stop</button></div></div>
            <h5 class="section">📦 Memcached</h5>
            <div class="card"><div class="card-header">Memcached commands</div><div class="card-body"><p>Status: <span id="s-memcached" class="off">OFF</span></p><button class="btn btn-success btn-xs" onclick="t('memcached','on')">▶ Start</button> <button class="btn btn-danger btn-xs" onclick="t('memcached','off')">■ Stop</button></div></div>
        </div>
    </div>

    <div class="row mt-4"><div class="col-12"><div class="card border-danger bg-dark"><div class="card-body text-center"><button class="btn btn-danger btn-lg px-5 fw-bold" onclick="stopAll()">🛑 EMERGENCY STOP ALL</button></div></div></div></div>
</div>

<script>
function upd(){fetch('/status').then(r=>r.json()).then(d=>{['cpu','mem','swap','net','io','nginx','mysql','postgresql','redis','memcached','docker','incidents'].forEach(k=>{const e=document.getElementById('s-'+k);if(e){e.innerText=d[k]?'ON':'OFF';e.className=d[k]?'on':'off';}});});}
function t(type,action){fetch('/toggle',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({type:type,action:action})}).then(()=>upd());}
function stopAll(){['cpu','mem','swap','net','io','nginx','mysql','postgresql','redis','memcached','docker','incidents'].forEach(k=>t(k,'off'));}
setInterval(upd,2000);upd();
</script>
</body>
</html>
"""

def cpu_worker():
    while stress_state["cpu"]:
        _ = sum(i**0.5 for i in range(10000))

def mem_worker():
    data = []
    while stress_state["mem"]:
        try:
            data.append(bytearray(10 * 1024 * 1024))
            time.sleep(0.05)
        except MemoryError:
            data = data[:len(data)//2]
        if len(data) > 200:
            data = data[100:]

def swap_worker():
    data = []
    while stress_state["swap"]:
        try:
            data.append(bytearray(50 * 1024 * 1024))
            time.sleep(0.3)
        except MemoryError:
            time.sleep(1)

def net_worker():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    payload = os.urandom(1400)
    while stress_state["net"]:
        try:
            sock.sendto(payload, ("127.0.0.1", random.randint(1, 65535)))
            s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s2.settimeout(0.01)
            try:
                s2.connect(("127.0.0.1", random.randint(60000, 65535)))
            except:
                pass
            s2.close()
        except:
            pass
        time.sleep(0.001)

def io_worker():
    fname = f"stress_io_{random.randint(1,20)}.tmp"
    while stress_state["io"]:
        try:
            with open(fname, "wb") as f:
                f.write(os.urandom(random.randint(1, 10) * 1024 * 1024))
                f.flush()
                os.fsync(f.fileno())
            with open(fname, "rb") as f:
                _ = f.read()
            os.remove(fname)
        except:
            pass
        time.sleep(0.02)

def nginx_worker():
    urls = [
        "/", "/api/v1/users", "/api/v1/orders", "/login", "/admin",
        "/nonexistent_404", "/health", "/static/app.js", "/images/logo.png",
        "/error_500"  
    ]
    vhosts = ["app1.local", "app2.local", "api.local", "admin.local"]
    user_agents = ["Mozilla/5.0 StressTest", "curl/7.68.0", "Python-urllib/3.9",
                   "ApacheBench/2.3", "Wget/1.21", "PostmanRuntime/7.28"]
    while stress_state["nginx"]:
        try:
            uri = random.choice(urls)
            headers = {
                "Host": random.choice(vhosts),
                "User-Agent": random.choice(user_agents),
                "X-Forwarded-For": f"{random.randint(1,255)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}",
            }
            resp = requests.get(f"http://127.0.0.1:80{uri}", timeout=0.5, headers=headers)
            if uri == "/error_500" and resp.status_code != 500:
                pass
        except:
            pass
        time.sleep(0.005)

def mysql_worker():
    try:
        import pymysql
    except:
        return
    while stress_state["mysql"]:
        try:
            conn = pymysql.connect(host="127.0.0.1", port=3306, user="monitor", password="monitor_pass",
                                   database="performance_schema", connect_timeout=2)
            with conn.cursor() as cur:
                cur.execute("SELECT SLEEP(0.1)")
                cur.execute("SELECT COUNT(*) FROM information_schema.tables")
            conn.close()
        except Exception as e:
            print(f"MySQL stress error: {e}")
        time.sleep(0.02)

def postgresql_worker():
    try:
        import psycopg2
    except:
        return
    while stress_state["postgresql"]:
        try:
            conn = psycopg2.connect(host="127.0.0.1", port=5432, user="postgres", password="postgres",
                                    dbname="postgres", connect_timeout=2)
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute("SELECT pg_sleep(0.05)")
                cur.execute("SELECT count(*) FROM pg_stat_activity")
            conn.close()
        except Exception as e:
            print(f"PostgreSQL stress error: {e}")
        time.sleep(0.03)

def redis_worker():
    try:
        import redis
    except:
        return
    while stress_state["redis"]:
        try:
            r = redis.Redis(host="127.0.0.1", port=6379, socket_connect_timeout=1)
            for i in range(random.randint(10, 100)):
                key = f"stress:key:{random.randint(1, 10000)}"
                r.set(key, ''.join(random.choices(string.ascii_letters, k=50)), ex=60)
                r.get(key)
            for i in range(random.randint(1, 20)):
                r.get(f"nonexistent:key:{random.randint(1, 10000)}")
            r.close()
        except Exception as e:
            print(f"Redis stress error: {e}")
        time.sleep(0.02)

def memcached_worker():
    while stress_state["memcached"]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            s.connect(("127.0.0.1", 11211))
            for i in range(random.randint(5, 30)):
                key = f"stress_key_{random.randint(1, 5000)}"
                val = "x" * random.randint(10, 500)
                s.sendall(f"set {key} 0 60 {len(val)}\r\n{val}\r\n".encode())
                s.recv(1024)
            for i in range(random.randint(10, 50)):
                key = f"stress_key_{random.randint(1, 10000)}"
                s.sendall(f"get {key}\r\n".encode())
                s.recv(1024)
            s.sendall(b"stats\r\n")
            s.recv(4096)
            s.close()
        except Exception as e:
            print(f"Memcached stress error: {e}")
        time.sleep(0.02)

def docker_worker():
    try:
        import docker
    except:
        return
    while stress_state["docker"]:
        try:
            client = docker.from_env()
            container = client.containers.run("alpine", "sleep 5", detach=True, remove=True)
            time.sleep(5)
        except Exception as e:
            print(f"Docker stress error: {e}")
            time.sleep(1)

def incident_worker():
    server_url = "http://192.168.0.101:5000"
    api_key = "default-key-123"
    headers = {"X-API-Key": api_key}
    hostname = socket.gethostname()
    while stress_state["incidents"]:
        try:
            payload = {
                "time": datetime.now().isoformat(),
                "host": hostname,
                "service": "nginx",
                "level": "warning",
                "message": "High rate of 5xx errors detected (stress test)",
                "source": "stress_test",
                "severity": "warning",
                "metric": "nginx_errors_5xx_total",
                "metric_value": random.randint(10, 100)
            }
            requests.post(f"{server_url}/api/alerts/report", json=payload, headers=headers, timeout=2)
            payload2 = {
                "time": datetime.now().isoformat(),
                "host": hostname,
                "service": "mysql",
                "level": "warning",
                "message": "MySQL active connections high (stress test)",
                "source": "stress_test",
                "severity": "warning",
                "metric": "mysql_active_connections",
                "metric_value": random.randint(20, 100)
            }
            requests.post(f"{server_url}/api/alerts/report", json=payload2, headers=headers, timeout=2)
        except:
            pass
        time.sleep(30)

def _start_thread(target):
    t = threading.Thread(target=target, daemon=True)
    t.start()
    return t

@app.route('/')
def index():
    return render_template_string(HTML_TEMPLATE)

@app.route('/status')
def status():
    return jsonify(stress_state)

@app.route('/toggle', methods=['POST'])
def toggle():
    data = request.json
    typ = data.get("type")
    on = (data.get("action") == "on")
    stress_state[typ] = on

    workers = {
        "cpu":        (cpu_worker,        multiprocessing.cpu_count()),
        "mem":        (mem_worker,        1),
        "swap":       (swap_worker,       2),
        "net":        (net_worker,        4),
        "io":         (io_worker,         3),
        "nginx":      (nginx_worker,      8),
        "mysql":      (mysql_worker,      4),
        "postgresql": (postgresql_worker, 4),
        "redis":      (redis_worker,      4),
        "memcached":  (memcached_worker,  4),
        "docker":     (docker_worker,     2),
        "incidents":  (incident_worker,   1),
    }

    if on and typ in workers:
        fn, count = workers[typ]
        for _ in range(count):
            _start_thread(fn)

    return jsonify({"status": "ok"})

if __name__ == '__main__':
    print("Starting stress test server on port 8080")
    app.run(host='0.0.0.0', port=8080)