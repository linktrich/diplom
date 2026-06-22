import pymysql
from .base import BaseCollector

class Collector(BaseCollector):
    def __init__(self, config):
        super().__init__(config)
        self.host = config.get('host', 'localhost')
        self.port = config.get('port', 3306)
        self.user = config.get('user')
        self.password = config.get('password')
        self.database = config.get('database', 'performance_schema')
        self.timeout = config.get('timeout', 5)

    def collect(self):
        result = {}
        try:
            conn = pymysql.connect(
                host=self.host,
                port=self.port,
                user=self.user,
                password=self.password,
                database=self.database,
                connect_timeout=self.timeout,
                charset='utf8mb4'
            )
            with conn.cursor() as cursor:
                cursor.execute("SHOW GLOBAL STATUS")
                status = {row[0]: row[1] for row in cursor.fetchall()}

                cursor.execute("SELECT COUNT(*) FROM information_schema.processlist WHERE command != 'Sleep'")
                active_conn = cursor.fetchone()[0]

                slow_queries = int(status.get('Slow_queries', 0))
                queries = int(status.get('Queries', 0))

                cursor.execute("""
                    SELECT table_schema, ROUND(SUM(data_length+index_length)/1024/1024, 2)
                    FROM information_schema.tables
                    GROUP BY table_schema
                """)
                db_sizes = {row[0]: row[1] for row in cursor.fetchall()}

                top_queries = []
                try:
                    cursor.execute("""
                        SELECT SCHEMA_NAME, DIGEST_TEXT, COUNT_STAR, SUM_TIMER_WAIT/1000000000 as total_time_ms
                        FROM performance_schema.events_statements_summary_by_digest
                        WHERE SCHEMA_NAME IS NOT NULL
                        ORDER BY COUNT_STAR DESC
                        LIMIT 10
                    """)
                    for row in cursor:
                        top_queries.append({
                            'db': row[0],
                            'query': row[1][:200],
                            'count': row[2],
                            'total_time_ms': row[3]
                        })
                except:
                    pass

                locks = 0
                try:
                    cursor.execute("SELECT COUNT(*) FROM information_schema.INNODB_TRX WHERE trx_state = 'RUNNING'")
                    locks = cursor.fetchone()[0]
                except:
                    pass

            conn.close()

            result['mysql'] = {
                'active_connections': active_conn,
                'slow_queries_total': slow_queries,
                'queries_total': queries,
                'bytes_received': int(status.get('Bytes_received', 0)),
                'bytes_sent': int(status.get('Bytes_sent', 0)),
                'innodb_rows_read': int(status.get('Innodb_rows_read', 0)),
                'innodb_rows_inserted': int(status.get('Innodb_rows_inserted', 0)),
                'innodb_rows_updated': int(status.get('Innodb_rows_updated', 0)),
                'innodb_rows_deleted': int(status.get('Innodb_rows_deleted', 0)),
                'threads_connected': int(status.get('Threads_connected', 0)),
                'threads_running': int(status.get('Threads_running', 0)),
                'locks': locks,
                'databases': [{'name': db, 'size_mb': size} for db, size in db_sizes.items()],
                'top_queries': top_queries
            }
        except Exception as e:
            self.log('ERROR', f"MySQL collect error: {e}")
        return result