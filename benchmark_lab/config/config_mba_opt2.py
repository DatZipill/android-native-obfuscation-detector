import omvll
from functools import lru_cache


class MbaOpt2Config(omvll.ObfuscationConfig):
    def obfuscate_arithmetic(self, mod: omvll.Module, func: omvll.Function):
        return omvll.ArithmeticOpt(2)


@lru_cache(maxsize=1)
def omvll_get_config() -> omvll.ObfuscationConfig:
    return MbaOpt2Config()
