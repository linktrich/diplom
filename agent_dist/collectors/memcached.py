from pymemcache.client.base import Client
from .base import BaseCollector

class Collector(BaseCollector):
    def collect(self):
        try:
            client = Client(
                (self.config.get('host', 'localhost'), self.config.get('port', 11211)),
                connect_timeout=self.config.get('timeout', 5),
                timeout=self.config.get('timeout', 5)
            )
            stats = client.stats()
            hits = int(stats.get(b'get_hits', 0))
            misses = int(stats.get(b'get_misses', 0))
            hit_ratio = (hits / (hits + misses)) * 100 if (hits + misses) > 0 else 0

            metrics = {
                'curr_connections': int(stats.get(b'curr_connections', 0)),
                'total_connections': int(stats.get(b'total_connections', 0)),
                'cmd_get': int(stats.get(b'cmd_get', 0)),
                'cmd_set': int(stats.get(b'cmd_set', 0)),
                'get_hits': hits,
                'get_misses': misses,
                'hit_ratio': hit_ratio,
                'bytes': int(stats.get(b'bytes', 0)),
                'limit_maxbytes': int(stats.get(b'limit_maxbytes', 0)),
            }

            return {
                'memcached': {
                    **metrics,           # числовые метрики для графиков
                    'stats': metrics     # снимок для таблицы на странице Memcached
                }
            }
        except Exception as e:
            self.log('ERROR', f"Memcached collect error: {e}")
            return {}