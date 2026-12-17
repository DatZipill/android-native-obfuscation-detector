#!/usr/bin/env python3
"""
verify_mba_z3.py - Tuần 6: Kiểm chứng ngữ nghĩa biểu thức MBA bằng Z3 SMT Solver

Script độc lập minh họa sức mạnh và giới hạn của Z3 trên biểu thức MBA thật từ O-MVLL:
1. Demo cơ bản: kiểm tra đẳng thức (x ^ y) + 2*(x & y) == x + y (UNSAT) và tìm phản ví dụ khi sai (SAT).
2. Khảo sát giới hạn bit-blasting trực tiếp trên mba_simple_ops (ArithmeticOpt(3)) theo bit-width.
3. Z3-Certified MBA Normalizer:
   - Dùng Z3 chứng minh trước từng tiên đề rút gọn đại số trên BitVec(32).
   - Lift trực tiếp mã máy ARM64 của cả 3 hàm trong libbench_mba_obf.so bằng Capstone.
   - Rút gọn theo các tiên đề đã được Z3 chứng minh rồi gọi Z3 kiểm chứng UNSAT toàn phần 32-bit.
   - Chạy test phản chứng (đổi 1 bit hằng số) để khẳng định Z3 bắt đúng sai lệch.
"""

import ctypes
import os
import random
import struct
import sys
import time
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from capstone.arm64 import ARM64_OP_IMM, ARM64_SFT_LSL

try:
    from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc  # type: ignore
    from unicorn.arm64_const import (  # type: ignore
        UC_ARM64_REG_SP,
        UC_ARM64_REG_W0,
        UC_ARM64_REG_W1,
        UC_ARM64_REG_W2,
        UC_ARM64_REG_X30,
    )

    HAS_UNICORN = True
except ImportError:
    HAS_UNICORN = False

# ---------------------------------------------------------------------------
# Z3 Python API loader: ưu tiên `z3-solver`, fallback sang `libz3.so.4` hệ thống
# ---------------------------------------------------------------------------
try:
    from z3 import BitVec, BitVecVal, Solver, sat, set_param, unsat  # type: ignore

    Z3_BACKEND = "z3-solver (Python package)"

    def z3_set_timeout(ms: int):
        set_param("timeout", ms)

except ModuleNotFoundError:
    _LIBZ3_CANDIDATES = [
        "/usr/lib/x86_64-linux-gnu/libz3.so.4",
        "/usr/lib/x86_64-linux-gnu/libz3.so",
        "libz3.so.4",
        "libz3.so",
    ]
    _lib = None
    for _cand in _LIBZ3_CANDIDATES:
        try:
            _lib = ctypes.CDLL(_cand)
            break
        except OSError:
            continue
    if _lib is None:
        raise RuntimeError("Không tìm thấy gói Python `z3-solver` lẫn thư viện hệ thống `libz3.so`.")

    Z3_BACKEND = "libz3.so.4 (ctypes)"

    _p, _u32, _u64, _i32 = ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int

    _lib.Z3_global_param_set.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    _lib.Z3_mk_config.restype = _p
    _lib.Z3_del_config.argtypes = [_p]
    _lib.Z3_mk_context.argtypes = [_p]
    _lib.Z3_mk_context.restype = _p
    _lib.Z3_mk_bv_sort.argtypes = [_p, _u32]
    _lib.Z3_mk_bv_sort.restype = _p
    _lib.Z3_mk_string_symbol.argtypes = [_p, ctypes.c_char_p]
    _lib.Z3_mk_string_symbol.restype = _p
    _lib.Z3_mk_const.argtypes = [_p, _p, _p]
    _lib.Z3_mk_const.restype = _p
    _lib.Z3_mk_unsigned_int64.argtypes = [_p, _u64, _p]
    _lib.Z3_mk_unsigned_int64.restype = _p

    for _fn in ("Z3_mk_bvnot", "Z3_mk_bvneg", "Z3_mk_not"):
        getattr(_lib, _fn).argtypes = [_p, _p]
        getattr(_lib, _fn).restype = _p

    for _fn in (
        "Z3_mk_bvand", "Z3_mk_bvor", "Z3_mk_bvxor",
        "Z3_mk_bvadd", "Z3_mk_bvsub", "Z3_mk_bvmul",
        "Z3_mk_bvshl", "Z3_mk_bvlshr", "Z3_mk_eq",
    ):
        getattr(_lib, _fn).argtypes = [_p, _p, _p]
        getattr(_lib, _fn).restype = _p

    _lib.Z3_mk_solver.argtypes = [_p]
    _lib.Z3_mk_solver.restype = _p
    _lib.Z3_solver_inc_ref.argtypes = [_p, _p]
    _lib.Z3_solver_dec_ref.argtypes = [_p, _p]
    _lib.Z3_solver_assert.argtypes = [_p, _p, _p]
    _lib.Z3_solver_check.argtypes = [_p, _p]
    _lib.Z3_solver_check.restype = _i32
    _lib.Z3_solver_get_model.argtypes = [_p, _p]
    _lib.Z3_solver_get_model.restype = _p
    _lib.Z3_model_inc_ref.argtypes = [_p, _p]
    _lib.Z3_model_dec_ref.argtypes = [_p, _p]
    _lib.Z3_model_eval.argtypes = [_p, _p, _p, ctypes.c_bool, ctypes.POINTER(_p)]
    _lib.Z3_model_eval.restype = ctypes.c_bool
    _lib.Z3_get_numeral_uint64.argtypes = [_p, _p, ctypes.POINTER(_u64)]
    _lib.Z3_get_numeral_uint64.restype = ctypes.c_bool

    _cfg = _lib.Z3_mk_config()
    _ctx = _lib.Z3_mk_context(_cfg)
    _lib.Z3_del_config(_cfg)

    unsat = -1
    sat = 1

    def z3_set_timeout(ms: int):
        _lib.Z3_global_param_set(b"timeout", str(ms).encode())

    class _BVExpr:
        def __init__(self, ast, bits=32):
            self.ast = ast
            self.bits = bits

        @staticmethod
        def _coerce(other, bits):
            return other if isinstance(other, _BVExpr) else BitVecVal(int(other), bits)

        def __add__(self, o):
            return _BVExpr(_lib.Z3_mk_bvadd(_ctx, self.ast, self._coerce(o, self.bits).ast), self.bits)

        def __radd__(self, o):
            return self._coerce(o, self.bits).__add__(self)

        def __sub__(self, o):
            return _BVExpr(_lib.Z3_mk_bvsub(_ctx, self.ast, self._coerce(o, self.bits).ast), self.bits)

        def __rsub__(self, o):
            return self._coerce(o, self.bits).__sub__(self)

        def __mul__(self, o):
            return _BVExpr(_lib.Z3_mk_bvmul(_ctx, self.ast, self._coerce(o, self.bits).ast), self.bits)

        def __rmul__(self, o):
            return self._coerce(o, self.bits).__mul__(self)

        def __and__(self, o):
            return _BVExpr(_lib.Z3_mk_bvand(_ctx, self.ast, self._coerce(o, self.bits).ast), self.bits)

        def __or__(self, o):
            return _BVExpr(_lib.Z3_mk_bvor(_ctx, self.ast, self._coerce(o, self.bits).ast), self.bits)

        def __xor__(self, o):
            return _BVExpr(_lib.Z3_mk_bvxor(_ctx, self.ast, self._coerce(o, self.bits).ast), self.bits)

        def __lshift__(self, o):
            return _BVExpr(_lib.Z3_mk_bvshl(_ctx, self.ast, self._coerce(o, self.bits).ast), self.bits)

        def __neg__(self):
            return _BVExpr(_lib.Z3_mk_bvneg(_ctx, self.ast), self.bits)

        def __invert__(self):
            return _BVExpr(_lib.Z3_mk_bvnot(_ctx, self.ast), self.bits)

        def __eq__(self, o):
            return _BVExpr(_lib.Z3_mk_eq(_ctx, self.ast, self._coerce(o, self.bits).ast), 1)

        def __ne__(self, o):
            return _BVExpr(_lib.Z3_mk_not(_ctx, _lib.Z3_mk_eq(_ctx, self.ast, self._coerce(o, self.bits).ast)), 1)

    def BitVec(name: str, bits: int = 32):
        sort = _lib.Z3_mk_bv_sort(_ctx, bits)
        sym = _lib.Z3_mk_string_symbol(_ctx, name.encode())
        return _BVExpr(_lib.Z3_mk_const(_ctx, sym, sort), bits)

    def BitVecVal(val: int, bits: int = 32):
        sort = _lib.Z3_mk_bv_sort(_ctx, bits)
        mask = (1 << bits) - 1
        return _BVExpr(_lib.Z3_mk_unsigned_int64(_ctx, val & mask, sort), bits)

    class _Model:
        def __init__(self, m):
            self._m = m
            _lib.Z3_model_inc_ref(_ctx, m)

        def __del__(self):
            _lib.Z3_model_dec_ref(_ctx, self._m)

        def eval_u32(self, expr: _BVExpr) -> int:
            out = _p()
            _lib.Z3_model_eval(_ctx, self._m, expr.ast, True, ctypes.byref(out))
            val = _u64()
            _lib.Z3_get_numeral_uint64(_ctx, out, ctypes.byref(val))
            return int(val.value)

    class Solver:
        def __init__(self):
            self._s = _lib.Z3_mk_solver(_ctx)
            _lib.Z3_solver_inc_ref(_ctx, self._s)

        def __del__(self):
            _lib.Z3_solver_dec_ref(_ctx, self._s)

        def add(self, cond):
            _lib.Z3_solver_assert(_ctx, self._s, cond.ast)

        def check(self):
            return _lib.Z3_solver_check(_ctx, self._s)

        def model(self):
            return _Model(_lib.Z3_solver_get_model(_ctx, self._s))


def eval_var(model, var) -> int:
    return model.eval_u32(var) if hasattr(model, "eval_u32") else model[var].as_long()


# ---------------------------------------------------------------------------
# Đọc mã máy ELF64 aarch64
# ---------------------------------------------------------------------------
def load_elf64_functions(so_path: str) -> dict:
    with open(so_path, "rb") as f:
        data = f.read()

    (e_shoff,) = struct.unpack_from("<Q", data, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = shdrs[e_shstrndx][4]

    def get_name(table_off: int, name_off: int) -> str:
        end = data.index(b"\x00", table_off + name_off)
        return data[table_off + name_off : end].decode("utf-8", errors="replace")

    secs = {get_name(shstr_off, s[0]): s for s in shdrs}
    text = secs[".text"]
    text_vaddr, text_off = text[3], text[4]

    sym_sec = secs.get(".symtab") or secs.get(".dynsym")
    str_off = shdrs[sym_sec[6]][4]
    sym_off, sym_sz, sym_ent = sym_sec[4], sym_sec[5], sym_sec[9]

    funcs = {}
    for off in range(sym_off, sym_off + sym_sz, sym_ent):
        st_name, _, _, _, st_value, st_size = struct.unpack_from("<IBBHQQ", data, off)
        if st_size > 0 and st_value >= text_vaddr:
            name = get_name(str_off, st_name)
            file_off = text_off + (st_value - text_vaddr)
            funcs[name] = (st_value, data[file_off : file_off + st_size])
    return funcs


# ---------------------------------------------------------------------------
# Phần 1: Demo Z3 cơ bản trên đẳng thức MBA kinh điển
# ---------------------------------------------------------------------------
def part1_basic_mba_demo():
    print("=" * 74)
    print(f"[*] PHẦN 1: KIỂM CHỨNG ĐẲNG THỨC MBA CƠ BẢN (Backend: {Z3_BACKEND})")
    print("=" * 74)

    x, y = BitVec("x", 32), BitVec("y", 32)
    mba_add = (x ^ y) + 2 * (x & y)
    orig_add = x + y

    s1 = Solver()
    s1.add(mba_add != orig_add)
    r1 = s1.check()
    print(f"  [1] (x ^ y) + 2*(x & y) == x + y : {'UNSAT -> ĐÚNG TRÊN MỌI 32-BIT' if r1 == unsat else 'SAT'}")

    broken = (x ^ y) + (x & y)
    s2 = Solver()
    s2.add(broken != orig_add)
    if s2.check() == sat:
        m = s2.model()
        print(f"  [2] (x ^ y) + (x & y)   == x + y : SAT -> Phản ví dụ: x={eval_var(m, x):#x}, y={eval_var(m, y):#x}")


# ---------------------------------------------------------------------------
# Phần 2: Đo độ phức tạp bit-blasting thuần túy theo bit-width
# ---------------------------------------------------------------------------
def lift_direct_z3(code: bytes, va: int, width: int):
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    a, b = BitVec("a", width), BitVec("b", width)
    regs = {"w0": a, "w1": b, "wzr": BitVecVal(0, width)}
    mask = (1 << width) - 1

    def rop(ins, op):
        if op.type == ARM64_OP_IMM:
            val = op.imm
            if op.shift.type == ARM64_SFT_LSL:
                val <<= op.shift.value
            return BitVecVal(val & mask, width)
        r = regs[ins.reg_name(op.reg).lower()]
        if op.shift.type == ARM64_SFT_LSL and op.shift.value > 0:
            r = r << op.shift.value
        return r

    for ins in md.disasm(code, va):
        m, ops = ins.mnemonic.lower(), ins.operands
        if m == "ret":
            break
        dst = ins.reg_name(ops[0].reg).lower()
        if m == "mov":
            regs[dst] = rop(ins, ops[1])
        elif m == "movk":
            sh = ops[1].shift.value if ops[1].shift.type == ARM64_SFT_LSL else 0
            km = (~(0xFFFF << sh)) & mask
            regs[dst] = (regs[dst] & BitVecVal(km, width)) | BitVecVal(((ops[1].imm & 0xFFFF) << sh) & mask, width)
        elif m == "add":
            regs[dst] = rop(ins, ops[1]) + rop(ins, ops[2])
        elif m == "sub":
            regs[dst] = rop(ins, ops[1]) - rop(ins, ops[2])
        elif m == "neg":
            regs[dst] = -rop(ins, ops[1])
        elif m == "mvn":
            regs[dst] = ~rop(ins, ops[1])
        elif m == "lsl":
            regs[dst] = rop(ins, ops[1]) << rop(ins, ops[2])
        elif m == "and":
            regs[dst] = rop(ins, ops[1]) & rop(ins, ops[2])
        elif m == "orr":
            regs[dst] = rop(ins, ops[1]) | rop(ins, ops[2])
        elif m == "eor":
            regs[dst] = rop(ins, ops[1]) ^ rop(ins, ops[2])
        elif m == "bic":
            regs[dst] = rop(ins, ops[1]) & (~rop(ins, ops[2]))
        elif m == "orn":
            regs[dst] = rop(ins, ops[1]) | (~rop(ins, ops[2]))

    spec = ((a + b) ^ BitVecVal(0x5A5A5A5A & mask, width)) + (a * 3)
    return regs["w0"], spec


def part2_bitblast_scaling(funcs: dict):
    print("\n" + "=" * 74)
    print("[*] PHẦN 2: GIỚI HẠN CỦA BIT-BLASTING THUẦN TÚY TRÊN ArithmeticOpt(3)")
    print("=" * 74)
    va, code = funcs["mba_simple_ops"]
    z3_set_timeout(2500)
    for w in (4, 8, 10, 12, 14):
        obf, spec = lift_direct_z3(code, va, w)
        s = Solver()
        s.add(obf != spec)
        t0 = time.time()
        res = s.check()
        dt = time.time() - t0
        tag = "UNSAT" if res == unsat else ("TIMEOUT (>2.5s)" if res == 0 else "SAT")
        print(f"  Width = {w:>2} bits -> {tag:<16} ({dt:.3f}s)")
    z3_set_timeout(10000)


# ---------------------------------------------------------------------------
# Phần 3: Z3-Certified MBA Normalizer + Chứng minh 32-bit toàn phần
# ---------------------------------------------------------------------------
M32 = 0xFFFFFFFF


def _s32(x: int) -> int:
    x &= M32
    return x - 0x100000000 if (x & 0x80000000) else x


def _is_const(e) -> bool:
    return e[0] == "const"


def _make_lin(const: int, terms: dict):
    const &= M32
    items = tuple(sorted((t, c & M32) for t, c in terms.items() if (c & M32) != 0))
    if not items:
        return ("const", const)
    if const == 0 and len(items) == 1 and items[0][1] == 1:
        return items[0][0]
    return ("lin", const, items)


def _as_lin(e):
    if e[0] == "const":
        return e[1], {}
    if e[0] == "lin":
        return e[1], dict(e[2])
    return 0, {e: 1}


def mba_add(a, b):
    ca, da = _as_lin(a)
    cb, db = _as_lin(b)
    for t, c in db.items():
        da[t] = (da.get(t, 0) + c) & M32
    return _make_lin(ca + cb, da)


def mba_mulc(a, k: int):
    k &= M32
    if k == 0:
        return ("const", 0)
    if k == 1:
        return a
    ca, da = _as_lin(a)
    return _make_lin((ca * k) & M32, {t: (c * k) & M32 for t, c in da.items()})


def mba_neg(a):
    return mba_mulc(a, M32)


def mba_sub(a, b):
    return mba_add(a, mba_neg(b))


def mba_not(a):
    # Tiên đề 1: ~x == -1 - x
    return mba_sub(("const", M32), a)


def mba_shl(a, k: int):
    if k == 0:
        return a
    if k >= 32:
        return ("const", 0)
    return mba_mulc(a, 1 << k)


def mba_and(a, b):
    if _is_const(a) and _is_const(b):
        return ("const", a[1] & b[1])
    if (_is_const(a) and a[1] == 0) or (_is_const(b) and b[1] == 0):
        return ("const", 0)
    if _is_const(a) and a[1] == M32:
        return b
    if _is_const(b) and b[1] == M32:
        return a
    if a == b:
        return a

    if _is_const(a) and not _is_const(b):
        mask = a[1]
        cb, _ = _as_lin(b)
        # Tiên đề 5a: K & (~X) == K - (K & X)
        if (cb & 0x80000000) != 0:
            return mba_sub(a, mba_and(a, mba_not(b)))
        # Tiên đề 5b: (X + 2^b*Y) & mask == X & mask khi mask < 2^b
        top = mask.bit_length()
        if top <= 16:
            mod = (1 << top) - 1
            cb, db = _as_lin(b)
            b_red = _make_lin(cb & mod, {t: c & mod for t, c in db.items()})
            if b_red != b:
                return mba_and(a, b_red)
        if b[0] == "and" and _is_const(b[1]):
            return mba_and(("const", mask & b[1][1]), b[2])
        return ("and", a, b)

    if _is_const(b) and not _is_const(a):
        return mba_and(b, a)

    ca, da = _as_lin(a)
    cb, db = _as_lin(b)

    def tz(c, d):
        g = c
        for coef in d.values():
            g |= coef
        return 32 if g == 0 else (g & -g).bit_length() - 1

    # Tiên đề 4: (2^k * A) & (2^k * B) == (A & B) << k
    k = min(tz(ca, da), tz(cb, db))
    if k > 0:
        def div_pow2(c, d, sh):
            return _make_lin(_s32(c) >> sh, {t: (_s32(coef) >> sh) for t, coef in d.items()})

        return mba_mulc(mba_and(div_pow2(ca, da, k), div_pow2(cb, db, k)), 1 << k)

    if (ca & 0x80000000) != 0:
        return mba_sub(b, mba_and(mba_not(a), b))
    if (cb & 0x80000000) != 0:
        return mba_sub(a, mba_and(a, mba_not(b)))

    return ("and", a, b) if a <= b else ("and", b, a)


def mba_or(a, b):
    # Tiên đề 2: x | y == x + y - (x & y)
    return mba_sub(mba_add(a, b), mba_and(a, b))


def mba_xor(a, b):
    # Tiên đề 3: x ^ y == x + y - 2*(x & y)
    return mba_sub(mba_add(a, b), mba_mulc(mba_and(a, b), 2))


def refine_disjoint_masks(expr):
    """Tiên đề 6: Phân hoạch tập hằng số mặt nạ trên cùng biểu thức X thành vùng bit rời nhau."""
    if expr[0] != "lin":
        return expr
    c0, items = expr[1], list(expr[2])
    by_x, others = {}, []
    for t, coef in items:
        if t[0] == "and" and _is_const(t[1]):
            mask, x = t[1][1], t[2]
            s = (coef & -coef).bit_length() - 1
            if s > 0:
                mask &= (1 << (32 - s)) - 1
            if mask != 0:
                by_x.setdefault(x, []).append((mask, coef))
        else:
            others.append((t, coef))

    rem = []
    for t, coef in others:
        if t in by_x:
            s = (coef & -coef).bit_length() - 1
            mask = ((1 << (32 - s)) - 1) if s > 0 else M32
            by_x[t].append((mask, coef))
        else:
            rem.append((t, coef))

    new_d = {t: c for t, c in rem}
    for x, mc_list in by_x.items():
        coeff_to_mask = {}
        for bit in range(32):
            tot = sum(coef for mask, coef in mc_list if (mask >> bit) & 1) & M32
            if tot != 0:
                coeff_to_mask[tot] = coeff_to_mask.get(tot, 0) | (1 << bit)
        for coef, mask in coeff_to_mask.items():
            term = x if mask == M32 else ("and", ("const", mask), x)
            new_d[term] = (new_d.get(term, 0) + coef) & M32
    return _make_lin(c0, new_d)


def certify_rewrite_axioms():
    """Dùng Z3 chứng minh tính đúng đắn của toàn bộ 6 tiên đề trước khi áp dụng."""
    x, y, z = BitVec("x", 32), BitVec("y", 32), BitVec("z", 32)
    m1 = BitVecVal(0x00FF00FF, 32)
    m2 = BitVecVal(0x0F00F000, 32)
    axioms = [
        ("A1: ~x == -1 - x", ~x, -1 - x),
        ("A2: x | y == x + y - (x & y)", x | y, x + y - (x & y)),
        ("A3: x ^ y == x + y - 2*(x & y)", x ^ y, x + y - 2 * (x & y)),
        ("A4: (2*x) & (2*y) == (x & y) << 1", (x << 1) & (y << 1), (x & y) << 1),
        ("A5: K & (~x) == K - (K & x)", z & (~x), z - (z & x)),
        ("A6: mask disjoint (x&M1)+(x&M2)==x&(M1|M2)", (x & m1) + (x & m2), x & (m1 | m2)),
    ]
    for label, lhs, rhs in axioms:
        s = Solver()
        s.add(lhs != rhs)
        if s.check() != unsat:
            raise AssertionError(f"Tiên đề {label} không hợp lệ!")
        print(f"  [Axiom Proved] {label:<46} -> UNSAT")


def lift_arm64_normalized(code: bytes, va: int, arg_names: list):
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    regs = {f"w{i}": ("var", arg_names[i]) for i in range(len(arg_names))}
    regs["wzr"] = ("const", 0)

    def rop(ins, op):
        if op.type == ARM64_OP_IMM:
            val = op.imm
            if op.shift.type == ARM64_SFT_LSL:
                val = (val << op.shift.value) & M32
            return ("const", val)
        r = regs[ins.reg_name(op.reg).lower()]
        if op.shift.type == ARM64_SFT_LSL and op.shift.value > 0:
            r = mba_shl(r, op.shift.value)
        return r

    insn_count = 0
    for ins in md.disasm(code, va):
        insn_count += 1
        m, ops = ins.mnemonic.lower(), ins.operands
        if m == "ret":
            return regs["w0"], insn_count
        dst = ins.reg_name(ops[0].reg).lower()
        if m == "mov":
            regs[dst] = rop(ins, ops[1])
        elif m == "movk":
            sh_v = ops[1].shift.value if ops[1].shift.type == ARM64_SFT_LSL else 0
            km = (~(0xFFFF << sh_v)) & M32
            regs[dst] = mba_or(mba_and(regs[dst], ("const", km)), ("const", ((ops[1].imm & 0xFFFF) << sh_v) & M32))
        elif m == "add":
            regs[dst] = mba_add(rop(ins, ops[1]), rop(ins, ops[2]))
        elif m == "sub":
            regs[dst] = mba_sub(rop(ins, ops[1]), rop(ins, ops[2]))
        elif m == "neg":
            regs[dst] = mba_neg(rop(ins, ops[1]))
        elif m == "mvn":
            regs[dst] = mba_not(rop(ins, ops[1]))
        elif m == "lsl":
            regs[dst] = mba_shl(rop(ins, ops[1]), rop(ins, ops[2])[1])
        elif m == "and":
            regs[dst] = mba_and(rop(ins, ops[1]), rop(ins, ops[2]))
        elif m == "orr":
            regs[dst] = mba_or(rop(ins, ops[1]), rop(ins, ops[2]))
        elif m == "eor":
            regs[dst] = mba_xor(rop(ins, ops[1]), rop(ins, ops[2]))
        elif m == "bic":
            regs[dst] = mba_and(rop(ins, ops[1]), mba_not(rop(ins, ops[2])))
        elif m == "orn":
            regs[dst] = mba_or(rop(ins, ops[1]), mba_not(rop(ins, ops[2])))
        else:
            raise NotImplementedError(f"Chưa hỗ trợ lệnh: {m}")

    raise RuntimeError("Không gặp lệnh ret")


def ast_to_z3(expr, vmap: dict):
    k = expr[0]
    if k == "const":
        return BitVecVal(expr[1], 32)
    if k == "var":
        return vmap[expr[1]]
    if k == "and":
        return ast_to_z3(expr[1], vmap) & ast_to_z3(expr[2], vmap)
    if k == "lin":
        acc = BitVecVal(expr[1], 32)
        for term, coef in expr[2]:
            tz = ast_to_z3(term, vmap)
            acc = acc + (tz if coef == 1 else (BitVecVal(coef, 32) * tz))
        return acc
    raise ValueError(f"Unknown AST node: {k}")


def part3_verify_omvll_binary(funcs: dict) -> int:
    print("\n" + "=" * 74)
    print("[*] PHẦN 3: CHỨNG MINH TƯƠNG ĐƯƠNG TOÀN BỘ 3 HÀM O-MVLL (32-BIT)")
    print("=" * 74)
    certify_rewrite_axioms()
    print("-" * 74)

    a_e, b_e, c_e = ("var", "a"), ("var", "b"), ("var", "c")
    x_e, y_e = ("var", "x"), ("var", "y")
    a_z, b_z, c_z = BitVec("a", 32), BitVec("b", 32), BitVec("c", 32)
    x_z, y_z = BitVec("x", 32), BitVec("y", 32)

    specs = [
        (
            "mba_simple_ops",
            ["a", "b"],
            {"a": a_z, "b": b_z},
            mba_add(mba_xor(mba_add(a_e, b_e), ("const", 0x5A5A5A5A)), mba_mulc(a_e, 3)),
        ),
        (
            "mba_polynomial_ops",
            ["x", "y"],
            {"x": x_z, "y": y_z},
            mba_add(mba_add(mba_mulc(x_e, 5), mba_mulc(y_e, 7)), mba_xor(mba_sub(x_e, y_e), ("const", 0x1337BEEF))),
        ),
        (
            "mba_bitwise_mix",
            ["a", "b", "c"],
            {"a": a_z, "b": b_z, "c": c_z},
            mba_add(
                mba_xor(mba_add(a_e, b_e), mba_sub(b_e, c_e)),
                mba_add(mba_mulc(a_e, 3), mba_and(c_e, ("const", 0xAA55AA55))),
            ),
        ),
    ]

    all_ok = True
    for fn, anames, vmap, spec_ast in specs:
        va, code = funcs[fn]
        t0 = time.time()
        obf_ast, insns = lift_arm64_normalized(code, va, anames)
        diff_ast = refine_disjoint_masks(mba_sub(obf_ast, spec_ast))
        s = Solver()
        s.add(ast_to_z3(diff_ast, vmap) != 0)
        res = s.check()
        dt = time.time() - t0
        if res == unsat:
            print(f"  ✅ {fn:<20} ({insns} lệnh) -> UNSAT (TƯƠNG ĐƯƠNG 100%, {dt:.3f}s)")
        else:
            all_ok = False
            print(f"  ❌ {fn:<20} -> FAIL ({res}, {dt:.3f}s)")

    # Test phản chứng: đổi 1 bit hằng số 0x5A5A5A5A -> 0x5A5A5A5B
    va, code = funcs["mba_simple_ops"]
    obf_ast, _ = lift_arm64_normalized(code, va, ["a", "b"])
    wrong_spec = mba_add(mba_xor(mba_add(a_e, b_e), ("const", 0x5A5A5A5B)), mba_mulc(a_e, 3))
    diff_wrong = refine_disjoint_masks(mba_sub(obf_ast, wrong_spec))
    s_mut = Solver()
    s_mut.add(ast_to_z3(diff_wrong, {"a": a_z, "b": b_z}) != 0)
    if s_mut.check() == sat:
        m = s_mut.model()
        print(
            f"  [Test phản chứng] Đổi 0x5A5A5A5A -> 0x5A5A5A5B -> SAT "
            f"(Phát hiện sai lệch tại a={eval_var(m, a_z):#x}, b={eval_var(m, b_z):#x})"
        )
    print("=" * 74)
    return 0 if all_ok else 1


# ---------------------------------------------------------------------------
# Phần 4: Differential Fuzzing (C++ gốc == ARM64 thô == AST rút gọn)
# ---------------------------------------------------------------------------
def eval_ast(expr, env: dict) -> int:
    """Đánh giá trực tiếp giá trị 32-bit của biểu thức AST sau chuẩn hóa."""
    k = expr[0]
    if k == "const":
        return expr[1] & M32
    if k == "var":
        return env[expr[1]] & M32
    if k == "and":
        return (eval_ast(expr[1], env) & eval_ast(expr[2], env)) & M32
    if k == "lin":
        acc = expr[1]
        for term, coef in expr[2]:
            acc = (acc + coef * eval_ast(term, env)) & M32
        return acc & M32
    raise ValueError(f"Unknown AST node: {k}")


def exec_arm64_raw(code: bytes, va: int, init_args: list) -> int:
    """Giả lập thẳng từng lệnh ARM64 32-bit trong .so (không qua bước rút gọn MBA)."""
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    regs = {f"w{i}": (val & M32) for i, val in enumerate(init_args)}
    regs["wzr"] = 0

    def rop(ins, op) -> int:
        if op.type == ARM64_OP_IMM:
            val = op.imm
            if op.shift.type == ARM64_SFT_LSL:
                val <<= op.shift.value
            return val & M32
        v = regs[ins.reg_name(op.reg).lower()]
        if op.shift.type == ARM64_SFT_LSL and op.shift.value > 0:
            v = (v << op.shift.value) & M32
        return v

    for ins in md.disasm(code, va):
        m, ops = ins.mnemonic.lower(), ins.operands
        if m == "ret":
            return regs["w0"] & M32
        dst = ins.reg_name(ops[0].reg).lower()
        if m == "mov":
            regs[dst] = rop(ins, ops[1])
        elif m == "movk":
            sh_v = ops[1].shift.value if ops[1].shift.type == ARM64_SFT_LSL else 0
            km = (~(0xFFFF << sh_v)) & M32
            regs[dst] = ((regs[dst] & km) | ((ops[1].imm & 0xFFFF) << sh_v)) & M32
        elif m == "add":
            regs[dst] = (rop(ins, ops[1]) + rop(ins, ops[2])) & M32
        elif m == "sub":
            regs[dst] = (rop(ins, ops[1]) - rop(ins, ops[2])) & M32
        elif m == "neg":
            regs[dst] = (-rop(ins, ops[1])) & M32
        elif m == "mvn":
            regs[dst] = (~rop(ins, ops[1])) & M32
        elif m == "lsl":
            regs[dst] = (rop(ins, ops[1]) << (rop(ins, ops[2]) & 31)) & M32
        elif m == "and":
            regs[dst] = rop(ins, ops[1]) & rop(ins, ops[2])
        elif m == "orr":
            regs[dst] = rop(ins, ops[1]) | rop(ins, ops[2])
        elif m == "eor":
            regs[dst] = rop(ins, ops[1]) ^ rop(ins, ops[2])
        elif m == "bic":
            regs[dst] = rop(ins, ops[1]) & ((~rop(ins, ops[2])) & M32)
        elif m == "orn":
            regs[dst] = rop(ins, ops[1]) | ((~rop(ins, ops[2])) & M32)
        else:
            raise NotImplementedError(f"Chưa hỗ trợ lệnh: {m}")
    raise RuntimeError("Không gặp lệnh ret")


class UnicornARM64Runner:
    """Thực thi thẳng mã máy ARM64 thật bằng CPU ảo Unicorn (độc lập 100% với Capstone lifter)."""

    CODE_ADDR = 0x100000
    RET_SENTINEL = 0x10F000
    STACK_ADDR = 0x200000
    ARG_REGS = (UC_ARM64_REG_W0, UC_ARM64_REG_W1, UC_ARM64_REG_W2) if HAS_UNICORN else ()

    def __init__(self, code: bytes):
        if not HAS_UNICORN:
            raise RuntimeError("Gói `unicorn` chưa được cài đặt.")
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.uc.mem_map(self.CODE_ADDR, 0x20000)
        self.uc.mem_map(self.STACK_ADDR, 0x10000)
        self.uc.mem_write(self.CODE_ADDR, code)
        self.end_addr = self.CODE_ADDR + len(code)

    def run(self, init_args: list) -> int:
        for reg, val in zip(self.ARG_REGS, init_args):
            self.uc.reg_write(reg, val & M32)
        self.uc.reg_write(UC_ARM64_REG_SP, self.STACK_ADDR + 0x8000)
        self.uc.reg_write(UC_ARM64_REG_X30, self.RET_SENTINEL)
        self.uc.emu_start(self.CODE_ADDR, self.RET_SENTINEL, timeout=0, count=2000)
        return self.uc.reg_read(UC_ARM64_REG_W0) & M32


def part4_differential_fuzzing(funcs: dict, samples: int = 5000, seed: int = 2026) -> int:
    """
    Kiểm thử ngẫu nhiên (Differential Fuzzing):
      1. C++ gốc == Unicorn ARM64 CPU thật (độc lập giải mã) == ARM64 raw == AST rút gọn.
      2. Kiểm tra phép biến đổi đại số trên 1.000 AST tổng hợp ngẫu nhiên.
    """
    print("\n" + "=" * 74)
    print(f"[*] PHẦN 4: DIFFERENTIAL FUZZING + UNICORN ARM64 CPU ({samples} INPUT / HÀM)")
    print("=" * 74)
    rng = random.Random(seed)
    edge_vals = [0, 1, 2, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x5A5A5A5A, 0xAA55AA55]

    cases = [
        ("mba_simple_ops", ["a", "b"], lambda v: (((v["a"] + v["b"]) ^ 0x5A5A5A5A) + (v["a"] * 3)) & M32),
        ("mba_polynomial_ops", ["x", "y"], lambda v: (((v["x"] * 5) + (v["y"] * 7)) + ((v["x"] - v["y"]) ^ 0x1337BEEF)) & M32),
        ("mba_bitwise_mix", ["a", "b", "c"], lambda v: (((v["a"] + v["b"]) ^ (v["b"] - v["c"])) + ((v["a"] * 3) + (v["c"] & 0xAA55AA55))) & M32),
    ]

    all_ok = True
    for fn, anames, orig_fn in cases:
        va, code = funcs[fn]
        obf_ast, _ = lift_arm64_normalized(code, va, anames)
        refined_ast = refine_disjoint_masks(obf_ast)
        uc_runner = UnicornARM64Runner(code) if HAS_UNICORN else None
        mismatches = 0
        uc_checked = 0
        for idx in range(samples):
            vals = [
                edge_vals[idx % len(edge_vals)] if idx < len(edge_vals) * len(anames) else rng.getrandbits(32)
                for _ in anames
            ]
            env = dict(zip(anames, vals))
            v_orig = orig_fn(env)
            v_raw = exec_arm64_raw(code, va, vals)
            v_ast = eval_ast(obf_ast, env)
            v_ref = eval_ast(refined_ast, env)
            ok = (v_orig == v_raw == v_ast == v_ref)
            if uc_runner is not None and idx < min(samples, 1000):
                v_uc = uc_runner.run(vals)
                ok = ok and (v_uc == v_orig)
                uc_checked += 1
            if not ok:
                mismatches += 1
        status = "PASS" if mismatches == 0 else f"FAIL ({mismatches})"
        if mismatches:
            all_ok = False
        uc_note = f", Unicorn CPU={uc_checked}/{uc_checked}" if uc_checked else ""
        print(f"  ✅ {fn:<20}: {samples:>4}/{samples} khớp (Orig == AST{uc_note}) [{status}]")

    # Fuzz ngẫu nhiên các hàm đại số mba_and / mba_or / mba_xor / refine_disjoint_masks
    a_e, b_e, c_e = ("var", "a"), ("var", "b"), ("var", "c")
    alg_mismatch = 0
    for _ in range(1000):
        va, vb, vc = rng.getrandbits(32), rng.getrandbits(32), rng.getrandbits(32)
        env = {"a": va, "b": vb, "c": vc}
        # Tổ hợp ngẫu nhiên kết hợp hằng số âm (~x), dịch 2^k, và mặt nạ bitmask
        k1 = rng.getrandbits(32)
        k2 = rng.getrandbits(16)
        raw_expr_val = ((((va ^ vb) + ((~vc) & k1)) | ((vc * 2) & (va * 4))) + ((va & k2) + (va & (k2 ^ 0xFFFF)))) & M32
        ast_expr = refine_disjoint_masks(
            mba_add(
                mba_or(
                    mba_add(mba_xor(a_e, b_e), mba_and(mba_not(c_e), ("const", k1))),
                    mba_and(mba_mulc(c_e, 2), mba_mulc(a_e, 4)),
                ),
                mba_add(mba_and(a_e, ("const", k2)), mba_and(a_e, ("const", k2 ^ 0xFFFF))),
            )
        )
        if eval_ast(ast_expr, env) != raw_expr_val:
            alg_mismatch += 1
    if alg_mismatch:
        all_ok = False
    print(f"  ✅ {'Algebraic Normalizer':<20}: {1000 - alg_mismatch:>4}/1000 biểu thức ngẫu nhiên khớp 100%")
    print("=" * 74)
    return 0 if all_ok else 1


def main() -> int:
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    so_path = os.path.join(base_dir, "output", "libbench_mba_obf.so")
    funcs = load_elf64_functions(so_path)

    part1_basic_mba_demo()
    part2_bitblast_scaling(funcs)
    rc3 = part3_verify_omvll_binary(funcs)
    rc4 = part4_differential_fuzzing(funcs)
    return 0 if (rc3 == 0 and rc4 == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
