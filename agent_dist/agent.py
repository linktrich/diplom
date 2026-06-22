#!/usr/bin/env python3
import os
import sys
import json
import time
import socket
import hashlib
import argparse
import signal
from datetime import datetime, timezone
from decimal import Decimal

import requests
import psutil
import yaml

from collectors import collectors

DEFAULT_CONFIG = {
    'server_url': 'http://localhost:5000',
    'api_key': 'default-key-123',
    'check_interval': 60,
    'retry_count': 3,
    'retry_delay': 5,
    'timeout': 10,
    'checks': {
        'system': True,
    },
    'logging': {
        'enabled': True,
        'file': '/var/log/audit-agent.log',
        'level': 'INFO'
    }
}

class DecimalEncoder(json.JSONEncoder):
    def default(self, obj):
        if isinstance(obj, Decimal):
            return float(obj)
        return super().default(obj)

def discover_server(timeout=2):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.settimeout(timeout)
    message = b'AUDIT_DISCOVER'
    try:
        sock.sendto(message, ('255.255.255.255', 5001))
        data, addr = sock.recvfrom(1024)
        ip = data.decode().strip()
        return ip
    except socket.timeout:
        return None
    except Exception as e:
        print(f"[DEBUG] Ошибка discovery: {e}")
        return None
    finally:
        sock.close()

def update_config_with_new_server(config_path, new_ip, port=5000):
    try:
        with open(config_path, 'r') as f:
            config = yaml.safe_load(f) or {}
    except Exception:
        config = {}
    new_url = f"http://{new_ip}:{port}"
    if 'server_url' in config:
        config['server_url'] = new_url
    elif 'agent_defaults' in config and isinstance(config['agent_defaults'], dict):
        config['agent_defaults']['server_url'] = new_url
    else:
        config['server_url'] = new_url
    with open(config_path, 'w') as f:
        yaml.dump(config, f, default_flow_style=False)
    return new_url

def is_server_reachable(url, timeout=2):
    try:
        resp = requests.get(f"{url}/api/health", timeout=timeout)
        return resp.status_code == 200
    except Exception:
        return False

class AuditAgent:
    def __init__(self, config):
        self.config = config
        self.hostname = socket.gethostname()
        self.api_key = self.config.get('api_key', 'default-key-123')
        self.agent_id = self._generate_agent_id()
        self.previous_data = {}
        self.collectors = {}
        self.reinit_collectors()
        self.setup_logging()
        self.server_url = self.config.get('server_url', 'http://localhost:5000') 
        self._ensure_server_reachable()
        self._print_info()
        self.send_status_to_server('online')

    def _ensure_server_reachable(self):
        if is_server_reachable(self.server_url):
            self.log('INFO', f"Сервер доступен по адресу {self.server_url}")
            return True
        
        self.log('WARNING', f"Сервер {self.server_url} недоступен, попытка обнаружить через broadcast.")
        new_ip = discover_server()
        if new_ip:
            self.log('INFO', f"Сервер обнаружен по IP: {new_ip}")
            config_path = os.path.join(os.path.dirname(__file__), 'config.yaml')
            try:
                new_url = update_config_with_new_server(config_path, new_ip)
                self.log('INFO', f"Конфиг обновлён: server_url = {new_url}")
                self.server_url = new_url
                if is_server_reachable(self.server_url):
                    self.log('INFO', f"Сервер теперь доступен")
                    return True
                else:
                    self.log('ERROR', f"Обнаруженный сервер {self.server_url} не отвечает")
            except Exception as e:
                self.log('ERROR', f"Ошибка обновления конфига: {e}")
        else:
            self.log('ERROR', "Сервер не обнаружен в сети. Проверьте, запущен ли сервер и доступен ли UDP broadcast (порт 5001).")
        return False

    def _generate_agent_id(self):
        try:
            mac = ':'.join(['{:02x}'.format((int(hashlib.md5(
                self.hostname.encode()).hexdigest(), 16) >> elements) & 0xff)
                for elements in range(0, 8*6, 8)][::-1])
            return hashlib.md5(mac.encode()).hexdigest()[:12]
        except:
            return hashlib.md5(self.hostname.encode()).hexdigest()[:12]

    def setup_logging(self):
        if self.config['logging']['enabled']:
            log_file = self.config['logging']['file']
            os.makedirs(os.path.dirname(log_file), exist_ok=True)

    def log(self, level, message):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_entry = f"[{timestamp}] [{level}] {message}\n"
        if self.config['logging']['enabled']:
            try:
                with open(self.config['logging']['file'], 'a') as f:
                    f.write(log_entry)
            except:
                pass
        print(log_entry.strip())

    def _print_info(self):
        self.log('INFO', f"Агент запущен на: {self.hostname}")
        self.log('INFO', f"Сервер: {self.server_url}")
        self.log('INFO', f"ID агента: {self.agent_id}")
        self.log('INFO', f"Интервал: {self.config['check_interval']} сек")
        self.log('INFO', f"Активные сборщики: {', '.join(self.collectors.keys())}")

    def reinit_collectors(self):
        self.collectors = {}
        for name, collector_class in collectors.items():
            if self.config.get('checks', {}).get(name, False):
                collector = collector_class(self.config.get(name, {}))
                collector.set_logger(self.log)
                self.collectors[name] = collector
        self.log('INFO', f"Reinitialized collectors: {', '.join(self.collectors.keys())}")

    def fetch_remote_config(self):
        if not self.server_url:
            return False
        headers = {'X-API-Key': self.api_key, 'X-Hostname': self.hostname}
        try:
            resp = requests.get(f"{self.server_url}/api/agent/config", headers=headers, timeout=5)
            if resp.status_code == 200:
                remote_cfg = resp.json()
                if remote_cfg:
                    self.config.update(remote_cfg)
                    config_path = os.path.join(os.path.dirname(__file__), 'config.yaml')
                    with open(config_path, 'w') as f:
                        yaml.dump(self.config, f, default_flow_style=False)
                    self.log('INFO', "Remote configuration applied and saved to config.yaml")
                    self.reinit_collectors()
                    return True
            else:
                self.log('WARNING', f"Failed to fetch remote config: HTTP {resp.status_code}")
        except Exception as e:
            self.log('WARNING', f"Error fetching remote config: {e}")
        return False

    def analyze_and_report_incidents(self, data):
        services = data.get('services', {})
        host = data.get('hostname')
        for svc_name, svc_data in services.items():
            if svc_name == 'system':
                cpu = svc_data.get('system', {}).get('cpu_percent_avg')
                if cpu and cpu > 90:
                    self.report_incident(host, svc_name, 'critical',
                                       f"High CPU usage: {cpu}%", 'cpu_percent_avg', cpu)
                mem = svc_data.get('system', {}).get('memory_percent')
                if mem and mem > 95:
                    self.report_incident(host, svc_name, 'critical',
                                       f"Memory exhaustion: {mem}%", 'memory_percent', mem)
            if svc_name == 'nginx':
                errs = svc_data.get('nginx_errors_5xx_total', 0)
                if errs > 0:
                    self.report_incident(host, svc_name, 'error',
                                       f"Nginx 5xx errors detected: {errs}", 'nginx_errors_5xx_total', errs)
            if svc_name in ['mysql', 'postgresql', 'redis', 'memcached']:
                conn_key = next((k for k in svc_data.keys() if 'connection' in k or 'client' in k), None)
                if conn_key:
                    val = svc_data[conn_key]
                    if isinstance(val, (int, float)) and val > 500:
                        self.report_incident(host, svc_name, 'warning',
                                           f"High connection count on {svc_name}: {val}", conn_key, val)

    def report_incident(self, host, service, level, message, metric=None, value=None):
        payload = {
            'time': datetime.now().isoformat(),
            'host': host,
            'service': service,
            'level': level,
            'message': f"AGENT_DETECTED: {message}",
            'source': 'agent_analyzer',
            'severity': level,
            metric: metric,
            'metric_value': value
        }
        try:
            requests.post(f"{self.server_url}/api/alerts/report",
                         json=payload, headers={'X-API-Key': self.api_key}, timeout=2)
        except:
            pass

    def collect_all_data(self):
        data = {
            'hostname': self.hostname,
            'agent_id': self.agent_id,
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'services': {}
        }
        for name, collector in self.collectors.items():
            try:
                result = collector.collect()
                if result:
                    data['services'].update(result)
            except Exception as e:
                self.log('ERROR', f"Collector {name} failed: {e}")
        self.analyze_and_report_incidents(data)
        return data

    def send_data(self, data):
        headers = {
            'Content-Type': 'application/json',
            'X-API-Key': self.api_key
        }
        for attempt in range(self.config['retry_count']):
            try:
                resp = requests.post(
                    f"{self.server_url}/api/metrics",
                    data=json.dumps(data, cls=DecimalEncoder),
                    headers=headers,
                    timeout=self.config['timeout']
                )
                if resp.status_code == 200:
                    self.log('INFO', "Данные отправлены")
                    return True
                else:
                    self.log('WARNING', f"Ошибка сервера: {resp.status_code}")
            except Exception as e:
                self.log('WARNING', f"Попытка {attempt+1} не удалась: {e}")
                time.sleep(self.config['retry_delay'])

        self.log('INFO', "Попытка повторно обнаружить сервер")
        new_ip = discover_server()
        if new_ip:
            self.log('INFO', f"Сервер обнаружен: {new_ip}")
            config_path = os.path.join(os.path.dirname(__file__), 'config.yaml')
            try:
                new_url = update_config_with_new_server(config_path, new_ip)
                self.log('INFO', f"Конфиг обновлён: server_url = {new_url}")
                self.server_url = new_url
            except Exception as e:
                self.log('ERROR', f"Не удалось обновить config.yaml: {e}")
                return False

            for attempt in range(self.config['retry_count']):
                try:
                    resp = requests.post(
                        f"{self.server_url}/api/metrics",
                        data=json.dumps(data, cls=DecimalEncoder),
                        headers=headers,
                        timeout=self.config['timeout']
                    )
                    if resp.status_code == 200:
                        self.log('INFO', "Данные отправлены после обновления URL")
                        return True
                except Exception as e:
                    self.log('WARNING', f"Повторная попытка {attempt+1} не удалась: {e}")
                    time.sleep(self.config['retry_delay'])
        else:
            self.log('ERROR', "Сервер не обнаружен")

        self.log('ERROR', "Не удалось отправить данные")
        self.save_local_backup(data)
        return False

    def save_local_backup(self, data):
        try:
            backup_dir = '/var/backup/audit-agent'
            os.makedirs(backup_dir, exist_ok=True)
            filename = f"{backup_dir}/audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            with open(filename, 'w') as f:
                json.dump(data, f, indent=2)
            self.log('INFO', f"Данные сохранены локально: {filename}")
        except Exception as e:
            self.log('ERROR', f"Ошибка сохранения бэкапа: {e}")

    def send_status_to_server(self, status):
        if not self.server_url:
            self.log('WARNING', f"Нет URL сервера, статус '{status}' не отправлен")
            return
        try:
            url = f"{self.server_url}/api/agent/status"
            headers = {'X-API-Key': self.api_key, 'Content-Type': 'application/json'}
            payload = {
                'hostname': self.hostname,
                'status': status,
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            resp = requests.post(url, json=payload, headers=headers, timeout=2)
            if resp.status_code == 200:
                self.log('INFO', f"Статус '{status}' отправлен на сервер")
            else:
                self.log('WARNING', f"Не удалось отправить статус '{status}': HTTP {resp.status_code}")
        except Exception as e:
            self.log('WARNING', f"Ошибка отправки статуса '{status}': {e}")

    def run_once(self):
        self.log('INFO', "="*50)
        self.log('INFO', f"Запуск аудита в {datetime.now().strftime('%H:%M:%S')}")
        data = self.collect_all_data()
        self.send_data(data)

    def run_daemon(self):
        self.log('INFO', "Запуск")
        self.fetch_remote_config()
        interval = self.config['check_interval']
        last_fetch = time.time()
        try:
            while True:
                start = time.time()
                self.run_once()
                elapsed = time.time() - start
                sleep_time = max(1, interval - elapsed)
                if time.time() - last_fetch > 600:
                    self.fetch_remote_config()
                    last_fetch = time.time()
                self.log('INFO', f"Ожидание {sleep_time:.1f} сек...")
                time.sleep(sleep_time)
        except KeyboardInterrupt:
            self.log('INFO', "(Ctrl+C)")
            self.send_status_to_server('offline')
            self.log('INFO', "Агент остановлен")
            sys.exit(0)
        except Exception as e:
            self.log('ERROR', f"ошибка: {e}")
            self.send_status_to_server('offline')
            raise

def signal_handler(sig, frame):
    print("\n offline")
    global current_agent
    if 'current_agent' in globals() and current_agent:
        current_agent.send_status_to_server('offline')
    sys.exit(0)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', help='URL сервера ')
    parser.add_argument('--api-key', help='API ключ')
    parser.add_argument('--interval', '-i', type=int, help='Интервал проверок')
    parser.add_argument('--daemon', '-d', action='store_true')
    parser.add_argument('--once', '-o', action='store_true')
    parser.add_argument('--verbose', '-v', action='store_true')
    args = parser.parse_args()

    config_file = os.path.join(os.path.dirname(__file__), 'config.yaml')
    config = DEFAULT_CONFIG.copy()
    if os.path.exists(config_file):
        try:
            with open(config_file, 'r') as f:
                file_config = yaml.safe_load(f) or {}
                config.update(file_config)
                if 'agent_defaults' in file_config and isinstance(file_config['agent_defaults'], dict):
                    for k, v in file_config['agent_defaults'].items():
                        config[k] = v
        except Exception as e:
            print(f"Ошибка загрузки config.yaml: {e}")

    if args.server:
        config['server_url'] = args.server
    if args.api_key:
        config['api_key'] = args.api_key
    if args.interval:
        config['check_interval'] = args.interval
    if args.verbose:
        config['logging']['level'] = 'DEBUG'

    global current_agent
    current_agent = AuditAgent(config)

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    if args.once:
        current_agent.run_once()
    elif args.daemon:
        current_agent.run_daemon()
    else:
        current_agent.run_once()

if __name__ == '__main__':
    if os.geteuid() != 0:
        print("запустите с sudo")
    main()