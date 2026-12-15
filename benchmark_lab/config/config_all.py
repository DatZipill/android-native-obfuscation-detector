import omvll
from functools import lru_cache

class AllPassesConfig(omvll.ObfuscationConfig):
    def obfuscate_string(self, mod: omvll.Module, func: omvll.Function, string: bytes):
        return omvll.StringEncOptLocal()

    def obfuscate_arithmetic(self, mod: omvll.Module, func: omvll.Function):
        return omvll.ArithmeticOpt(3)

    def flatten_cfg(self, mod: omvll.Module, func: omvll.Function):
        return omvll.ControlFlowFlatteningOpt(True)

@lru_cache(maxsize=1)
def omvll_get_config() -> omvll.ObfuscationConfig:
    return AllPassesConfig()
