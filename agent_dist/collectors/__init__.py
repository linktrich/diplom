import importlib
import pkgutil

__all__ = ['collectors']

collectors = {}

for loader, module_name, is_pkg in pkgutil.iter_modules(__path__):
    if module_name != 'base':
        module = importlib.import_module(f'.{module_name}', __package__)
        if hasattr(module, 'Collector'):
            collectors[module_name] = module.Collector