import omvll
from functools import lru_cache

class MbaConfig(omvll.ObfuscationConfig):
    def obfuscate_arithmetic(self, mod: omvll.Module, func: omvll.Function):
        # Biến đổi biểu thức số học thành MBA (Mixed Boolean-Arithmetic) qua 3 rounds
        return omvll.ArithmeticOpt(3)

@lru_cache(maxsize=1)
def omvll_get_config() -> omvll.ObfuscationConfig:
    return MbaConfig()
