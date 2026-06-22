import docker
from .base import BaseCollector

class Collector(BaseCollector):
    def __init__(self, config):
        super().__init__(config)
        self.socket = config.get('socket', 'unix://var/run/docker.sock')
        self.timeout = config.get('timeout', 30)

    def collect(self):
        result = {}
        try:
            client = docker.DockerClient(base_url=self.socket, timeout=self.timeout)
            containers = client.containers.list(all=True)
            containers_data = []
            images_data = []

            for container in containers:
                info = {
                    'name': container.name,
                    'id': container.short_id,
                    'image': container.image.tags[0] if container.image.tags else container.image.id[:12],
                    'status': container.status,
                    'state': container.attrs['State']['Status']
                }
                if container.status == 'running':
                    try:
                        stats = container.stats(stream=False)
                        # CPU
                        cpu_delta = stats['cpu_stats']['cpu_usage']['total_usage'] - stats['precpu_stats']['cpu_usage']['total_usage']
                        system_delta = stats['cpu_stats']['system_cpu_usage'] - stats['precpu_stats']['system_cpu_usage']
                        cpu_percent = 0.0
                        if system_delta > 0 and cpu_delta > 0:
                            cpu_percent = (cpu_delta / system_delta) * 100.0 * stats['cpu_stats']['online_cpus']
                        # Memory
                        memory = stats['memory_stats']['usage'] / (1024 * 1024)
                        networks = stats.get('networks')
                        rx = 0
                        tx = 0
                        if networks and isinstance(networks, dict):
                            for iface in networks.values():
                                if iface and isinstance(iface, dict):
                                    rx += iface.get('rx_bytes', 0)
                                    tx += iface.get('tx_bytes', 0)
                        info.update({
                            'cpu_percent': round(cpu_percent, 2),
                            'memory_mb': round(memory, 2),
                            'network_rx_bytes': rx,
                            'network_tx_bytes': tx,
                            'block_read': 0,
                            'block_write': 0
                        })
                    except Exception as e:
                        self.log('WARNING', f"Stats error for {container.name}: {e}")
                        info.update({'cpu_percent': 0, 'memory_mb': 0, 'network_rx_bytes': 0, 'network_tx_bytes': 0, 'block_read': 0, 'block_write': 0})
                else:
                    info.update({'cpu_percent': 0, 'memory_mb': 0, 'network_rx_bytes': 0, 'network_tx_bytes': 0, 'block_read': 0, 'block_write': 0})
                containers_data.append(info)

            images = client.images.list()
            for image in images:
                images_data.append({
                    'id': image.id[:12],
                    'tags': image.tags,
                    'size_mb': round(image.attrs['Size'] / (1024*1024), 2) if 'Size' in image.attrs else 0
                })

            result['docker'] = {
                'containers': containers_data,
                'images': images_data
            }
        except Exception as e:
            self.log('ERROR', f"Docker collect error: {e}")
        return result
