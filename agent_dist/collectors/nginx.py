import os
import re
import time
import requests
from collections import defaultdict
from .base import BaseCollector

class Collector(BaseCollector):
    def __init__(self, config):
        super().__init__(config)
        self.access_log = config.get('access_log', '/var/log/nginx/access.log')
        self.stub_status_url = config.get('stub_status_url', 'http://localhost/nginx_status')
        self.timeout = config.get('timeout', 3)
        self.prev_stats = {}
        self.prev_log_pos = 0

    def collect(self):
        result = {}
        try:
            status_data = self._get_stub_status()
            if status_data:
                result.update(status_data)
        except Exception as e:
            self.log('ERROR', f"Nginx stub_status error: {e}")

        try:
            log_stats = self._parse_access_log()
            if log_stats:
                result.update(log_stats)
        except Exception as e:
            self.log('ERROR', f"Nginx access log error: {e}")

        return {'nginx': result}

    def _get_stub_status(self):
        try:
            resp = requests.get(self.stub_status_url, timeout=self.timeout)
            if resp.status_code != 200:
                return None
            text = resp.text
            lines = text.split('\n')
            active = 0
            requests_total = 0
            reading = writing = waiting = 0
            if len(lines) > 0 and 'Active connections' in lines[0]:
                active = int(lines[0].split(':')[1].strip())
            if len(lines) >= 3:
                parts = lines[2].split()
                if len(parts) >= 3:
                    requests_total = int(parts[2])
            if len(lines) >= 4 and 'Reading' in lines[3]:
                parts = lines[3].split()
                reading = int(parts[1])
                writing = int(parts[3])
                waiting = int(parts[5])

            now = time.time()
            req_per_sec = 0
            if 'last_requests' in self.prev_stats:
                time_diff = now - self.prev_stats['last_time']
                if time_diff > 0:
                    req_diff = requests_total - self.prev_stats['last_requests']
                    req_per_sec = req_diff / time_diff
            self.prev_stats['last_requests'] = requests_total
            self.prev_stats['last_time'] = now

            return {
                'active_connections': active,
                'requests_total': requests_total,
                'requests_per_sec': round(req_per_sec, 2),
                'reading': reading,
                'writing': writing,
                'waiting': waiting
            }
        except Exception as e:
            self.log('ERROR', f"Error getting stub_status: {e}")
            return None

    def _parse_access_log(self):
        if not os.path.exists(self.access_log):
            self.log('WARNING', f"Access log not found: {self.access_log}")
            return None

        log_pattern = re.compile(
            r'(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "(?P<method>\S+) (?P<uri>\S+) \S+" '
            r'(?P<status>\d+) (?P<bytes>\d+) "(?P<referer>[^"]*)" "(?P<ua>[^"]*)" '
            r'(?P<rt>[\d.]+) (?P<host>\S+)'
        )

        stats = {
            'total_requests': 0,
            'status_codes': defaultdict(int),
            'vhosts': defaultdict(lambda: {'requests': 0, 'bytes': 0, 'total_time': 0.0}),
            'client_ips': defaultdict(lambda: {'requests': 0, 'bytes': 0}),
            'user_agents': defaultdict(int),
            'uris': defaultdict(lambda: {'requests': 0, 'bytes': 0, 'total_time': 0.0, 'errors_4xx': 0, 'errors_5xx': 0})
        }

        try:
            with open(self.access_log, 'r') as f:
                if self.prev_log_pos:
                    f.seek(self.prev_log_pos)
                else:
                    f.seek(0, 2)
                    size = f.tell()
                    if size > 10 * 1024 * 1024:
                        f.seek(max(0, size - 10 * 1024 * 1024))
                    else:
                        f.seek(0)

                for line in f:
                    match = log_pattern.match(line)
                    if not match:
                        continue
                    data = match.groupdict()
                    ip = data['ip']
                    uri = data['uri']
                    ua = data['ua']
                    host = data['host']
                    status = int(data['status'])
                    bytes_sent = int(data['bytes'])
                    request_time = float(data['rt'])

                    stats['total_requests'] += 1
                    stats['status_codes'][str(status)] += 1

                    stats['vhosts'][host]['requests'] += 1
                    stats['vhosts'][host]['bytes'] += bytes_sent
                    stats['vhosts'][host]['total_time'] += request_time

                    stats['client_ips'][ip]['requests'] += 1
                    stats['client_ips'][ip]['bytes'] += bytes_sent

                    stats['user_agents'][ua] += 1

                    stats['uris'][uri]['requests'] += 1
                    stats['uris'][uri]['bytes'] += bytes_sent
                    stats['uris'][uri]['total_time'] += request_time
                    if 400 <= status < 500:
                        stats['uris'][uri]['errors_4xx'] += 1
                    elif 500 <= status < 600:
                        stats['uris'][uri]['errors_5xx'] += 1

                self.prev_log_pos = f.tell()
        except Exception as e:
            self.log('ERROR', f"Error reading access log: {e}")
            return None

        result = {
            'total_requests': stats['total_requests'],
            'status_codes': dict(stats['status_codes']),
            'top_vhosts': [
                {'name': k, 'requests': v['requests'], 'bytes': v['bytes'],
                 'avg_response_time': round(v['total_time'] / v['requests'], 3) if v['requests'] else 0}
                for k, v in sorted(stats['vhosts'].items(), key=lambda x: x[1]['requests'], reverse=True)[:10]
            ],
            'top_client_ips': [
                {'ip': k, 'requests': v['requests'], 'bytes': v['bytes']}
                for k, v in sorted(stats['client_ips'].items(), key=lambda x: x[1]['requests'], reverse=True)[:10]
            ],
            'top_user_agents': [
                {'ua': k, 'requests': v}
                for k, v in sorted(stats['user_agents'].items(), key=lambda x: x[1], reverse=True)[:10]
            ],
            'top_uri_errors': [
                {'uri': k, 'errors_4xx': v['errors_4xx'], 'errors_5xx': v['errors_5xx'], 'requests': v['requests']}
                for k, v in sorted(stats['uris'].items(),
                                   key=lambda x: x[1]['errors_4xx'] + x[1]['errors_5xx'], reverse=True)[:10]
            ]
        }
        return result
