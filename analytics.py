import json
import sqlite3
import statistics
import pytz
from datetime import datetime, timedelta
from db import query_metrics, insert_alert, get_recent_alerts, query_alerts
import db as _db


def _pstdev(values):
    if len(values) < 2:
        return 0.0
    return float(statistics.pstdev(values))

def detect_anomalies(host, service, metric, threshold=2, window_minutes=60):
    end = datetime.now(pytz.UTC)
    start = end - timedelta(minutes=window_minutes)
    data = query_metrics(host, service, metric, start.isoformat(), end.isoformat())
    if len(data) < 5:
        return []
    values = [float(d['metric_value']) for d in data]
    mean = statistics.fmean(values)
    std = _pstdev(values)
    anomalies = []
    for d in data:
        val = float(d['metric_value'])
        diff = abs(val - mean)
        is_anomaly = False
        if std > 0.001:
            if diff > threshold * std:
                is_anomaly = True
        elif diff > mean * 0.5 and diff > 0.1:
            is_anomaly = True

        if is_anomaly:
            anomalies.append(d)
            recent = query_alerts(host=host, limit=5)
            duplicate = any(a['service'] == service and metric in a['message'] for a in recent)
            if not duplicate:
                insert_alert(
                    d['time'], host, service, 'warning',
                    f"Anomaly for {metric}: {val:.2f} (mean={mean:.2f}, std={std:.2f})",
                    source='anomaly',
                    state='firing',
                    severity='warning',
                    metric=metric,
                    metric_value=val,
                    started_at=d['time'],
                )
    return anomalies

def compute_sli_slo(host, window_hours=24, slo_target=99.9):
    end = datetime.now(pytz.UTC)
    start = end - timedelta(hours=window_hours)

    total_data = query_metrics(host, 'nginx', 'nginx_requests_total',
                               start.isoformat(), end.isoformat())
    error_data = query_metrics(host, 'nginx', 'nginx_errors_5xx_total',
                               start.isoformat(), end.isoformat())

    if not total_data or sum(d['metric_value'] for d in total_data) == 0:
        snapshot_res = _sli_from_snapshots(host, start, end, slo_target)
        if snapshot_res:
            return snapshot_res

    total = sum(d['metric_value'] for d in total_data) if total_data else 0
    errors = sum(d['metric_value'] for d in error_data) if error_data else 0

    if total == 0:
        return None

    sli = (total - errors) / total * 100.0
    budget_range = 100.0 - slo_target
    allowed_errors = int(total * (1 - slo_target / 100.0))   # <-- добавлено!

    return {
        'host': host,
        'window_hours': window_hours,
        'slo_target': slo_target,
        'sli': round(sli, 4),
        'total_requests': int(total),
        'total_errors': int(errors),
        'error_budget_consumed_pct': round((errors / allowed_errors) * 100 if allowed_errors > 0 else 0, 2),
        'error_budget_remaining_pct': round(min(100, max(0, (sli - (100 - budget_range)) / budget_range * 100)), 2),
        'allowed_errors': allowed_errors,
        'status': 'ok' if sli >= slo_target else 'violated',
    }


def _sli_from_snapshots(host, start, end, slo_target):
    with sqlite3.connect(_db.DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute(
            '''SELECT data FROM snapshots
               WHERE host=? AND service='nginx' AND snapshot_type='status_codes'
               AND time BETWEEN ? AND ?
               ORDER BY time DESC LIMIT 500''',
            (host, start.isoformat(), end.isoformat())
        )
        rows = cursor.fetchall()

    if not rows:
        return None

    total = errors = 0
    for row in rows:
        codes = json.loads(row['data'])
        for code, count in codes.items():
            total += count
            if str(code).startswith('5'):
                errors += count

    if total == 0:
        return None

    sli = (total - errors) / total * 100.0
    budget_range = 100.0 - slo_target

    return {
        'host': host,
        'window_hours': int((end - start).total_seconds() / 3600),
        'slo_target': slo_target,
        'sli': round(sli, 4),
        'total_requests': int(total),
        'total_errors': int(errors),
        'error_budget_consumed_pct': round(max(0, (slo_target - sli) / budget_range * 100), 2),
        'error_budget_remaining_pct': round(min(100, max(0, (sli - (100 - budget_range)) / budget_range * 100)), 2),
        'allowed_errors': int(total * (1 - slo_target / 100.0)),
        'status': 'ok' if sli >= slo_target else 'violated',
    }


def compute_sli_slo_all_hosts(window_hours=24, slo_target=99.9):
    with sqlite3.connect(_db.DB_PATH) as conn:
        cursor = conn.execute('SELECT DISTINCT host FROM metrics UNION SELECT DISTINCT host FROM snapshots')
        hosts = [r[0] for r in cursor.fetchall()]
    results = {}
    for host in hosts:
        r = compute_sli_slo(host, window_hours, slo_target)
        if r:
            results[host] = r
    return results

def detect_incidents(host, service, metric,
                     threshold_value=None, threshold_sigma=2,
                     window_minutes=120, min_duration_minutes=2):
    end = datetime.now(pytz.UTC)
    start = end - timedelta(minutes=window_minutes)
    data = query_metrics(host, service, metric, start.isoformat(), end.isoformat())

    if len(data) < 5:
        return {'incidents': [], 'mttd_min': None, 'avg_mttr_min': None,
                'host': host, 'service': service, 'metric': metric}

    values = [float(d['metric_value']) for d in data]
    times = [datetime.fromisoformat(d['time']) for d in data]

    if threshold_value is None:
        threshold_value = statistics.fmean(values) + threshold_sigma * _pstdev(values)

    incidents = []
    in_incident = False
    inc_start = inc_peak = None

    for t, v in zip(times, values):
        if v > threshold_value:
            if not in_incident:
                in_incident = True
                inc_start = t
                inc_peak = v
            else:
                inc_peak = max(inc_peak, v)
        else:
            if in_incident:
                duration = (t - inc_start).total_seconds() / 60
                if duration >= min_duration_minutes:
                    incidents.append({
                        'start': inc_start.isoformat(),
                        'end': t.isoformat(),
                        'duration_min': round(duration, 1),
                        'peak_value': round(float(inc_peak), 2),
                        'threshold': round(threshold_value, 2),
                        'metric': metric,
                        'open': False,
                        'host': host,
                        'service': service,
                        'severity': 'warning' if threshold_value < 100 else 'critical',
                        'message': f"Incident detected: {metric} exceeded {threshold_value:.2f} for {duration:.1f} min"
                    })
                in_incident = False

    if in_incident and inc_start:
        duration = (end - inc_start).total_seconds() / 60
        if duration >= min_duration_minutes:
            incidents.append({
                'start': inc_start.isoformat(),
                'end': None,
                'duration_min': round(duration, 1),
                'peak_value': round(float(inc_peak), 2),
                'threshold': round(threshold_value, 2),
                'metric': metric,
                'open': True,
                'host': host,
                'service': service,
                'severity': 'warning' if threshold_value < 100 else 'critical',
                'message': f"Incident detected: {metric} exceeded {threshold_value:.2f} for {duration:.1f} min (ongoing)"
            })

    for inc in incidents:
        try:
            level = 'critical' if inc.get('severity') == 'critical' else 'warning'
            message = inc.get('message', f"Incident for {metric}")
            ts = inc['start']
            _db.insert_alert(
                ts=ts,
                host=host,
                service=service,
                level=level,
                message=message,
                source='incident',
                state='firing' if inc.get('open', False) else 'resolved',
                severity=level,
                metric=metric,
                metric_value=inc.get('peak_value'),
                threshold=inc.get('threshold'),
                started_at=ts
            )
        except Exception as e:
            print(f"Failed to insert incident into alerts: {e}")

    mttd_min = avg_mttr_min = None
    if incidents:
        mttd_min = round((datetime.fromisoformat(incidents[0]['start']) - start).total_seconds() / 60, 1)
        closed = [i for i in incidents if not i.get('open')]
        if closed:
            avg_mttr_min = round(float(statistics.fmean([i['duration_min'] for i in closed])), 1)

    return {
        'host': host,
        'service': service,
        'metric': metric,
        'threshold': round(threshold_value, 2),
        'window_minutes': window_minutes,
        'incidents': incidents,
        'incident_count': len(incidents),
        'mttd_min': mttd_min,
        'avg_mttr_min': avg_mttr_min,
    }

def correlate_anomalies(window_hours=24, bucket_minutes=5):
    end = datetime.now()
    start = end - timedelta(hours=window_hours)
    alerts = get_recent_alerts(500)
    filtered = []
    for a in alerts:
        try:
            dt_str = a['time'].replace('Z', '+00:00') 
            dt = datetime.fromisoformat(dt_str)
            dt_naive = dt.replace(tzinfo=None)
            if dt_naive >= start:
                filtered.append(a)
        except Exception:
            continue
    alerts = filtered

    if not alerts:
        return []

    bucket_secs = bucket_minutes * 60
    t0 = start.timestamp()
    buckets = {}
    for alert in alerts:
        dt_str = alert['time'].replace('Z', '+00:00')
        dt = datetime.fromisoformat(dt_str).replace(tzinfo=None)
        t = dt.timestamp()
        idx = int((t - t0) // bucket_secs)
        buckets.setdefault(idx, []).append(alert)

    result = []
    for idx in sorted(buckets.keys()):
        items = buckets[idx]
        bs = datetime.fromtimestamp(t0 + idx * bucket_secs)
        be = datetime.fromtimestamp(t0 + (idx + 1) * bucket_secs)
        hosts = list({a['host'] for a in items})
        services = list({a.get('service', '') for a in items if a.get('service')})
        score = min(1.0, (len(hosts) * max(1, len(services))) / 6.0)
        result.append({
            'bucket_start': bs.isoformat(),
            'bucket_end': be.isoformat(),
            'alerts': items,
            'hosts_involved': hosts,
            'services_involved': services,
            'alert_count': len(items),
            'correlation_score': round(score, 2),
        })
    return result


def correlate_errors_with_annotations(host, window_hours=24):
    end = datetime.now()
    start = end - timedelta(hours=window_hours)
    error_data = query_metrics(host, 'nginx', 'nginx_errors_5xx_total',
                               start.isoformat(), end.isoformat())
    if not error_data:
        return []
    alerts = query_alerts(host=host, since=start.isoformat())
    correlations = []
    for err in error_data:
        if err['metric_value'] > 0:
            err_time = datetime.fromisoformat(err['time'])
            related_alerts = [
                a for a in alerts
                if abs((datetime.fromisoformat(a['time']) - err_time).total_seconds()) < 300
            ]
            if related_alerts:
                correlations.append({
                    'time': err['time'],
                    'error_count': err['metric_value'],
                    'related_alerts': related_alerts
                })
    return correlations

def _least_squares_line(x, y):
    n = len(x)
    if n < 2 or n != len(y):
        return None, None, None
    mx = statistics.fmean(x)
    my = statistics.fmean(y)
    sxx = sum((xi - mx) ** 2 for xi in x)
    if sxx == 0:
        return None, None, None
    sxy = sum((xi - mx) * (yi - my) for xi, yi in zip(x, y))
    slope = sxy / sxx
    intercept = my - slope * mx
    ss_tot = sum((yi - my) ** 2 for yi in y)
    if ss_tot == 0:
        r2 = 1.0
    else:
        ss_res = sum((yi - (slope * xi + intercept)) ** 2 for xi, yi in zip(x, y))
        r2 = 1.0 - (ss_res / ss_tot)
    return slope, intercept, r2


def _linear_forecast(data, days_forecast, unit_label='', clamp_min=None, clamp_max=None):
    if len(data) < 2:
        return None
    sorted_data = sorted(data, key=lambda x: x['time'])
    
    n_points = min(30, len(sorted_data))
    recent_data = sorted_data[-n_points:]

    timestamps = [datetime.fromisoformat(d['time']).timestamp() for d in recent_data]
    t0 = min(timestamps)
    X = [(ts - t0) / 86400.0 for ts in timestamps]
    y = [float(d['metric_value']) for d in recent_data]
    slope, intercept, r2 = _least_squares_line(X, y)
    if slope is None:
        return None
    last_ts = timestamps[-1]
    points = []
    for i in range(1, days_forecast + 1):
        x_future = X[-1] + i
        pred = slope * x_future + intercept
        val = float(pred)
        if clamp_min is not None:
            val = max(clamp_min, val)
        if clamp_max is not None:
            val = min(clamp_max, val)
        date = (datetime.fromtimestamp(last_ts) + timedelta(days=i)).isoformat()
        points.append({'date': date, 'value': round(val, 4)})
    return {
        'history': [{'time': d['time'], 'value': float(d['metric_value'])} for d in sorted_data[-50:]],
        'forecast': points,
        'slope_per_day': round(float(slope), 4),
        'r2': round(float(r2), 4),
        'unit': unit_label,
    }


def forecast_disk_usage(host, days_history=30, days_forecast=7):
    end = datetime.now()
    start = end - timedelta(days=days_history)
    data = query_metrics(host, 'system', 'system_disk_usage_percent',
                         start.isoformat(), end.isoformat())
    if not data:
        data = query_metrics(host, 'system', 'disk_usage_percent',
                             start.isoformat(), end.isoformat())
    return _linear_forecast(data, days_forecast, '%', clamp_min=0, clamp_max=100)


def forecast_inode_usage(host, days_history=30, days_forecast=7):
    end = datetime.now()
    start = end - timedelta(days=days_history)
    data = query_metrics(host, 'system', 'system_disk_inode_percent',
                         start.isoformat(), end.isoformat())
    if not data:
        data = query_metrics(host, 'system', 'disk_inode_percent',
                             start.isoformat(), end.isoformat())
    return _linear_forecast(data, days_forecast, '%', clamp_min=0, clamp_max=100)


def forecast_connections(host, service, days_history=7, days_forecast=3):
    metric_map = {
        'mysql':      'mysql_active_connections',
        'postgresql': 'postgresql_active_connections',
        'redis':      'redis_connected_clients',
        'memcached':  'memcached_curr_connections',
    }
    metric = metric_map.get(service)
    if not metric:
        return None
    end = datetime.now()
    start = end - timedelta(days=days_history)
    data = query_metrics(host, service, metric, start.isoformat(), end.isoformat())
    return _linear_forecast(data, days_forecast, 'connections', clamp_min=0)


def forecast_all(host, days_history=14, days_forecast=7):
    result = {}
    
    disk = forecast_disk_usage(host, days_history, days_forecast)
    if disk:
        result['disk_usage'] = disk
    inode = forecast_inode_usage(host, days_history, days_forecast)
    if inode:
        result['inode_usage'] = inode

    for svc in ['mysql', 'postgresql', 'redis', 'memcached']:
        fc = forecast_connections(host, svc, days_history, days_forecast)
        if fc:
            result[f'{svc}_connections'] = fc

    nginx_req = _forecast_numeric_metric(host, 'nginx', 'nginx_requests_per_sec', days_history, days_forecast, 'req/s', clamp_min=0)
    if nginx_req:
        result['nginx_requests'] = nginx_req

    nginx_err = _forecast_numeric_metric(host, 'nginx', 'nginx_errors_5xx_total', days_history, days_forecast, 'errors', clamp_min=0)
    if nginx_err:
        result['nginx_errors'] = nginx_err

    docker_cont = _forecast_numeric_metric(host, 'docker', 'docker_containers_running', days_history, days_forecast, 'containers', clamp_min=0)
    if docker_cont:
        result['docker_containers'] = docker_cont

  
    mysql_queries = _forecast_numeric_metric(host, 'mysql', 'mysql_queries_total', days_history, days_forecast, 'queries', clamp_min=0)
    if mysql_queries:
        result['mysql_queries'] = mysql_queries


    mysql_slow = _forecast_numeric_metric(host, 'mysql', 'mysql_slow_queries_total', days_history, days_forecast, 'slow queries', clamp_min=0)
    if mysql_slow:
        result['mysql_slow_queries'] = mysql_slow

    pg_trans = _forecast_numeric_metric(host, 'postgresql', 'postgresql_total_transactions', days_history, days_forecast, 'trans', clamp_min=0)
    if pg_trans:
        result['postgresql_transactions'] = pg_trans

    pg_dead = _forecast_numeric_metric(host, 'postgresql', 'postgresql_dead_tuples', days_history, days_forecast, 'dead tuples', clamp_min=0)
    if pg_dead:
        result['postgresql_dead_tuples'] = pg_dead

    return result or None


def forecast_app_resource_usage(host, service, metric, days_history=14, days_forecast=7):
    return _forecast_numeric_metric(host, service, metric, days_history, days_forecast,
                                    unit_label='value', clamp_min=0)


def _forecast_numeric_metric(host, service, metric, days_history, days_forecast,
                             unit_label='', clamp_min=None, clamp_max=None):
    end = datetime.now(pytz.UTC)
    start = end - timedelta(days=days_history)
    data = query_metrics(host, service, metric, start.isoformat(), end.isoformat())
    return _linear_forecast(data, days_forecast, unit_label, clamp_min=clamp_min, clamp_max=clamp_max)


def service_analytics_bundle(
        host, service,
        window_hours_slo=24, slo_target=99.9,
        incident_window_minutes=120,
        days_history_fc=14, days_forecast_fc=7,
        alerts_limit=15):
   
    service = (service or '').strip().lower()
    out = {
        'host': host,
        'service': service,
        'slo': None,
        'incidents': [],
        'forecasts': {},
        'alerts': [],
        'metrics_analysis': {}
    }

    with sqlite3.connect(_db.DB_PATH) as conn:
        cursor = conn.execute(
            'SELECT DISTINCT metric_name FROM metrics WHERE host=? AND service=?',
            (host, service)
        )
        metrics = [r[0] for r in cursor.fetchall()]

    key_metrics = [m for m in metrics if any(kw in m.lower() for kw in
        ['cpu', 'memory', 'swap', 'disk', 'network', 'active', 'connection',
         'request', 'error', 'query', 'transaction', 'lock', 'hit', 'command',
         'slow', 'dead', 'bytes', 'client', 'ratio'])]
    if not key_metrics:
        key_metrics = metrics[:8]

    for m in key_metrics:
        fc = _forecast_numeric_metric(host, service, m, days_history_fc, days_forecast_fc)
        if fc:
            out['forecasts'][m] = fc

    now = datetime.now(pytz.UTC)
    end_ts = now.isoformat()
    start_ts = (now - timedelta(hours=window_hours_slo)).isoformat()
    anomaly_alerts = query_alerts(host=host, service=service, source='anomaly',
                                   since=start_ts, limit=500)
    metric_anomaly_counts = {}
    for a in anomaly_alerts:
        m = a.get('metric', '')
        if m:
            metric_anomaly_counts[m] = metric_anomaly_counts.get(m, 0) + 1
    for m, cnt in metric_anomaly_counts.items():
        out['metrics_analysis'][m] = {'anomaly_count': cnt}

    if service == 'nginx':
        out['slo'] = compute_sli_slo(host, window_hours_slo, slo_target)

    now_dt = datetime.now(pytz.UTC)
    start_ts_inc = (now_dt - timedelta(minutes=incident_window_minutes)).isoformat()
    with sqlite3.connect(_db.DB_PATH) as conn:
        cursor = conn.execute(
            'SELECT DISTINCT service, metric_name FROM metrics WHERE host=? AND time BETWEEN ? AND ?',
            (host, start_ts_inc, now_dt.isoformat())
        )
        available = {(r[0], r[1]) for r in cursor}

    for svc, metric_name in available:
        if svc != service and service != 'system' and service != 'docker':
            continue
        if service == 'docker' and svc != 'docker':
            continue
        if service == 'system' and svc != 'system':
            continue

        kw = {}
        if svc == 'system' and 'cpu' in metric_name and 'percent' in metric_name:
            kw['threshold_value'] = 80
        elif any(x in metric_name.lower() for x in ['connection', 'client', 'request', 'error', 'status', 'transaction', 'lock', 'query', 'command']):
            kw['threshold_sigma'] = 2
        elif 'percent' in metric_name.lower():
            kw['threshold_value'] = 80
        else:
            kw['threshold_sigma'] = 2

        r = detect_incidents(host, svc, metric_name,
                             window_minutes=incident_window_minutes, **kw)
        if r.get('incidents'):
            for inc in r['incidents']:
                out['incidents'].append(inc)

    if service == 'system':
        disk = forecast_disk_usage(host, days_history_fc, days_forecast_fc)
        if disk:
            out['forecasts']['disk_usage'] = disk
        inode = forecast_inode_usage(host, days_history_fc, days_forecast_fc)
        if inode:
            out['forecasts']['inode_usage'] = inode
    elif service in ('mysql', 'postgresql', 'redis', 'memcached'):
        fc = forecast_connections(host, service, days_history_fc, days_forecast_fc)
        if fc:
            out['forecasts']['connections'] = fc
    elif service == 'docker':
        disk = forecast_disk_usage(host, days_history_fc, days_forecast_fc)
        if disk:
            out['forecasts']['disk_usage'] = disk

    alerts = _db.get_recent_alerts(max(100, alerts_limit * 5))
    for a in alerts:
        if a.get('host') != host:
            continue
        asvc = (a.get('service') or '').lower()
        if service == 'system':
            out['alerts'].append(a)
        elif service == 'docker' and asvc == 'docker':  
            out['alerts'].append(a)
        elif asvc == service:
            out['alerts'].append(a)
        if len(out['alerts']) >= alerts_limit:
            break

    for a in out['alerts']:
        exists = any(i.get('start') == a['time'] and i.get('message') == a['message'] for i in out['incidents'])
        if not exists:
            out['incidents'].append({
                'start': a['time'],
                'end': a['time'],
                'duration_min': 0,
                'message': a['message'],
                'severity': a.get('severity', 'warning'),
                'source': 'alert_db',
                'metric': a.get('metric', 'n/a'),
                'service': a.get('service')
            })

    return out