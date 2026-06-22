import psycopg2
from .base import BaseCollector

class Collector(BaseCollector):
    def __init__(self, config):
        super().__init__(config)
        self.host = config.get('host', 'localhost')
        self.port = config.get('port', 5432)
        self.user = config.get('user')
        self.password = config.get('password')
        self.dbname = config.get('database', 'postgres')
        self.timeout = config.get('timeout', 5)

    def collect(self):
        result = {}
        conn = None
        try:
            conn = psycopg2.connect(
                host=self.host,
                port=self.port,
                user=self.user,
                password=self.password,
                dbname=self.dbname,
                connect_timeout=self.timeout
            )
            conn.autocommit = True
            with conn.cursor() as cursor:
                cursor.execute("ROLLBACK")
                cursor.execute("SELECT count(*) FROM pg_stat_activity WHERE state = 'active'")
                active_conn = cursor.fetchone()[0]

                cursor.execute("SELECT sum(xact_commit + xact_rollback) FROM pg_stat_database")
                total_xact = cursor.fetchone()[0] or 0

                cursor.execute("""
                    SELECT datname, pg_database_size(datname)/1024/1024 as size_mb
                    FROM pg_database
                """)
                db_sizes = [{'name': row[0], 'size_mb': row[1]} for row in cursor.fetchall()]

                top_queries = []
                time_col = 'total_time'
                try:
                    cursor.execute("""
                        SELECT column_name 
                        FROM information_schema.columns 
                        WHERE table_name='pg_stat_statements' AND column_name='total_exec_time'
                    """)
                    if cursor.fetchone():
                        time_col = 'total_exec_time'
                except:
                    pass
                try:
                    cursor.execute(f"""
                        SELECT dbid, query, calls, {time_col}, rows
                        FROM pg_stat_statements
                        ORDER BY {time_col} DESC
                        LIMIT 10
                    """)
                    for row in cursor:
                        top_queries.append({
                            'dbid': row[0],
                            'query': row[1][:200] if row[1] else '',
                            'calls': row[2],
                            'total_time_ms': row[3],
                            'rows': row[4]
                        })
                except Exception as e:
                    self.log('WARNING', f"pg_stat_statements query failed: {e}")

                cursor.execute("SELECT count(*) FROM pg_locks WHERE granted = false")
                locks = cursor.fetchone()[0]

                dead_tuples = 0
                try:
                    cursor.execute("SELECT sum(n_dead_tup) FROM pg_stat_user_tables")
                    dead_tuples = cursor.fetchone()[0] or 0
                except:
                    pass

            result['postgresql'] = {
                'active_connections': active_conn,
                'total_transactions': total_xact,
                'databases': db_sizes,
                'top_queries': top_queries,
                'locks': locks,
                'dead_tuples': dead_tuples
            }
        except Exception as e:
            self.log('ERROR', f"PostgreSQL collect error: {e}")
        finally:
            if conn:
                conn.close()
        return result
