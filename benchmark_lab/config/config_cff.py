import omvll
from functools import lru_cache

class CffConfig(omvll.ObfuscationConfig):
    def flatten_cfg(self, mod: omvll.Module, func: omvll.Function):
        # Làm phẳng luồng điều khiển (Control Flow Flattening) với dispatcher loop
        return omvll.ControlFlowFlatteningOpt(True)

@lru_cache(maxsize=1)
def omvll_get_config() -> omvll.ObfuscationConfig:
    return CffConfig()
