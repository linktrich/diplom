class BaseCollector:
    def __init__(self, config):
        self.config = config
        self.logger = None

    def set_logger(self, logger_func):
        self.logger = logger_func

    def log(self, level, message):
        if self.logger:
            self.logger(level, message)

    def collect(self):
        raise NotImplementedError