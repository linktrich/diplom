import logging
import operator
from datetime import datetime, timedelta

import db

log = logging.getLogger(__name__)


_OPS = {
    '>':  operator.gt,
    '<':  operator.lt,
    '>=': operator.ge,
    '<=': operator.le,
    '==': operator.eq,
    '!=': operator.ne,
}


def _format_message(rule, host, value):
    return (
        f"{rule['service']}.{rule['metric']} on {host} is "
        f"{value:.2f} {rule['comparison']} {rule['threshold']} "
        f"for >= {rule['duration_seconds']}s"
    )


def _hosts_for_rule(rule):
    if rule.get('host_filter'):
        return [rule['host_filter']]
    return db.list_distinct_hosts()


def _evaluate_rule_for_host(rule, host, now):
    op = _OPS.get(rule['comparison'])
    if op is None:
        log.warning("Unknown comparison %r in rule %s", rule['comparison'], rule['id'])
        return

    duration = max(int(rule['duration_seconds']), 1)
    threshold = float(rule['threshold'])

    start = (now - timedelta(seconds=duration)).isoformat()
    end = now.isoformat()
    points = db.query_metrics(host, rule['service'], rule['metric'], start, end, limit=10000)

    open_alert = db.find_open_alert(rule['id'], host)

    if not points:
        return

    values = [float(p['metric_value']) for p in points if p['metric_value'] is not None]
    if not values:
        return

    all_violating = all(op(v, threshold) for v in values)
    last_value = values[-1]

    enough_points = len(values) >= 2 or duration <= 60

    if all_violating and enough_points:
        if open_alert is None:
            ts = points[-1]['time']
            db.insert_alert(
                ts=ts,
                host=host,
                service=rule['service'],
                level=rule['severity'],
                message=_format_message(rule, host, last_value),
                source='rule',
                state='firing',
                severity=rule['severity'],
                rule_id=rule['id'],
                metric=rule['metric'],
                metric_value=last_value,
                threshold=threshold,
                started_at=ts,
            )
            log.info("Opened alert: rule=%s host=%s value=%s", rule['id'], host, last_value)
    else:
        if open_alert is not None:
            db.resolve_alert(open_alert['id'])
            log.info("Resolved alert id=%s rule=%s host=%s", open_alert['id'], rule['id'], host)


def evaluate_rules():
    now = datetime.now()
    try:
        rules = db.list_rules(only_enabled=True)
    except Exception:
        log.exception("Failed to load alert rules")
        return

    for rule in rules:
        try:
            for host in _hosts_for_rule(rule):
                _evaluate_rule_for_host(rule, host, now)
        except Exception:
            log.exception("Failed to evaluate rule id=%s", rule.get('id'))
