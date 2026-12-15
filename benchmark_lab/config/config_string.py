import omvll
from functools import lru_cache

class StringConfig(omvll.ObfuscationConfig):
    def obfuscate_string(self, mod: omvll.Module, func: omvll.Function, string: bytes):
        # StringEncOptLocal giải mã chuỗi trực tiếp tại nơi gọi bằng vòng lặp XOR
        return omvll.StringEncOptLocal()

@lru_cache(maxsize=1)
def omvll_get_config() -> omvll.ObfuscationConfig:
    return StringConfig()
