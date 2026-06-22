import psutil
import subprocess
import os 
from .base import BaseCollector

class Collector(BaseCollector):
    def __init__(self, config):
        super().__init__(config)
        self.disk_threshold = config.get('disk_threshold', 80)

    def collect(self):
        try:
            cpu_percent_per_core = psutil.cpu_percent(interval=1, percpu=True)
            cpu_avg = sum(cpu_percent_per_core) / len(cpu_percent_per_core) if cpu_percent_per_core else 0

            mem = psutil.virtual_memory()
            swap = psutil.swap_memory()

            disk_io_total = psutil.disk_io_counters()
            disk_io_per_disk = psutil.disk_io_counters(perdisk=True)

            net = psutil.net_io_counters()

            partitions = []
            for part in psutil.disk_partitions(all=False):
                try:
                    usage = psutil.disk_usage(part.mountpoint)
                    partitions.append({
                        'device': part.device,
                        'mountpoint': part.mountpoint,
                        'fstype': part.fstype,
                        'total_gb': round(usage.total / (1024**3), 2),
                        'used_gb': round(usage.used / (1024**3), 2),
                        'free_gb': round(usage.free / (1024**3), 2),
                        'usage_percent': usage.percent
                    })
                except:
                    continue

            iostat_data = self._get_iostat()

            top_cpu = []
            top_mem = []
            for proc in sorted(psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent']),
                               key=lambda p: p.info['cpu_percent'] or 0, reverse=True)[:10]:
                top_cpu.append({
                    'pid': proc.info['pid'],
                    'name': proc.info['name'],
                    'cpu_percent': proc.info['cpu_percent']
                })
            for proc in sorted(psutil.process_iter(['pid', 'name', 'memory_percent']),
                               key=lambda p: p.info['memory_percent'] or 0, reverse=True)[:10]:
                top_mem.append({
                    'pid': proc.info['pid'],
                    'name': proc.info['name'],
                    'memory_percent': proc.info['memory_percent']
                })

            root_usage = psutil.disk_usage('/')
            disk_usage_percent = root_usage.percent

            stat = os.statvfs('/')
            inode_total = stat.f_files
            inode_used = inode_total - stat.f_ffree
            inode_percent = (inode_used / inode_total) * 100 if inode_total > 0 else 0

            result = {
                'system': {
                    'cpu_percent_avg': round(cpu_avg, 2),
                    'cpu_percent_per_core': [round(c, 2) for c in cpu_percent_per_core],
                    'memory_percent': mem.percent,
                    'memory_available_mb': round(mem.available / (1024*1024), 2),
                    'swap_percent': swap.percent,
                    'swap_used_mb': round(swap.used / (1024*1024), 2),
                    'disk_read_bytes': disk_io_total.read_bytes if disk_io_total else 0,
                    'disk_write_bytes': disk_io_total.write_bytes if disk_io_total else 0,
                    'disk_read_time_ms': disk_io_total.read_time if disk_io_total else 0,
                    'disk_write_time_ms': disk_io_total.write_time if disk_io_total else 0,
                    'network_bytes_sent': net.bytes_sent,
                    'network_bytes_recv': net.bytes_recv,
                    'network_packets_sent': net.packets_sent,
                    'network_packets_recv': net.packets_recv,
                    'network_errin': net.errin,
                    'network_errout': net.errout,
                    'network_dropin': net.dropin,
                    'network_dropout': net.dropout,
                    'partitions': partitions,
                    'disk_io_per_disk': {
                        disk: {
                            'read_bytes': vals.read_bytes,
                            'write_bytes': vals.write_bytes,
                            'read_time': vals.read_time,
                            'write_time': vals.write_time
                        } for disk, vals in disk_io_per_disk.items()
                    },
                    'iostat': iostat_data,
                    'top_cpu_processes': top_cpu,
                    'top_memory_processes': top_mem,
                    'disk_usage_percent': round(disk_usage_percent, 2),
                    'disk_inode_percent': round(inode_percent, 2)
                }
            }
            return result
        except Exception as e:
            self.log('ERROR', f"System collector error: {e}")
            return {}

    def _get_iostat(self):
        try:
            result = subprocess.run(['iostat', '-x', '-d', '1', '2'],
                                    capture_output=True, text=True, timeout=3)
            lines = result.stdout.splitlines()
            return {'raw_output': lines[-20:]}
        except Exception as e:
            return {'error': str(e)}