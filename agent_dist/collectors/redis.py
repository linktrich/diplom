import redis
from .base import BaseCollector

class Collector(BaseCollector):
    def __init__(self, config):
        super().__init__(config)
        self.host = config.get('host', 'localhost')
        self.port = config.get('port', 6379)
        self.db = config.get('db', 0)
        self.password = config.get('password')
        self.timeout = config.get('timeout', 5)

    def collect(self):
        result = {}
        try:
            if self.password is None or self.password == '':
                r = redis.Redis(
                    host=self.host,
                    port=self.port,
                    db=self.db,
                    socket_connect_timeout=self.timeout,
                    decode_responses=True
                )
            else:
                r = redis.Redis(
                    host=self.host,
                    port=self.port,
                    db=self.db,
                    password=self.password,
                    socket_connect_timeout=self.timeout,
                    decode_responses=True
                )
            info = r.info()
            hits = int(info.get('keyspace_hits', 0))
            misses = int(info.get('keyspace_misses', 0))
            hit_ratio = (hits / (hits + misses)) * 100 if (hits + misses) > 0 else 0
            result['redis'] = {
                'connected_clients': info.get('connected_clients', 0),
                'used_memory': info.get('used_memory', 0),
                'total_commands_processed': info.get('total_commands_processed', 0),
                'keyspace_hits': hits,
                'keyspace_misses': misses,
                'hit_ratio': round(hit_ratio, 2),
            }
            keyspace = {}
            for key, value in info.items():
                if key.startswith('db'):
                    if isinstance(value, str):
                        parts = value.split(',')
                        db_info = {}
                        for part in parts:
                            if '=' in part:
                                k, v = part.split('=')
                                try:
                                    db_info[k] = int(v)
                                except:
                                    db_info[k] = v
                        keyspace[key] = db_info
                    elif isinstance(value, dict):
                        keyspace[key] = value
                    else:
                        keyspace[key] = {}
            result['redis']['keyspace'] = keyspace
        except Exception as e:
            self.log('ERROR', f"Redis collect error: {e}")
        return result
