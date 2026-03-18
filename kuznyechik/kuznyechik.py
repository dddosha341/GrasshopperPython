"""
Блочный шифр «Кузнечик» (ГОСТ 34.12-2015).
Ключ 256 бит, блок 128 бит, 10 раундов.
"""

from typing import List, Callable

from . import tables
from . import l_transform

BLOCK_SIZE: int = 16
KEY_SIZE: int = 32

S = tables.SBOX
S_INV = tables.SBOX_INV


def _xor_block(a: bytearray, b: bytes) -> None:
    for i in range(16):
        a[i] ^= b[i]


def _s_apply(block: bytearray, s_table: tuple) -> None:
    for i in range(16):
        block[i] = s_table[block[i]]


# Константы C_i = L(Vec_128(i)) для i=1..32. Vec_128(i) — 128-битное представление i (младший байт первый).
def _build_constants() -> List[bytes]:
    """C_i = L(Vec_128(i)). Vec_128(i) — 128 бит, младший байт в block[15]."""
    constants: List[bytes] = []
    for i in range(1, 33):
        v = bytearray(16)
        v[15] = i & 0xFF
        if i >= 256:
            v[14] = (i >> 8) & 0xFF
        l_transform.l_transform_reference(v)
        # Результат L уже в порядке block[0]=старший
        constants.append(bytes(v))
    return constants


_ROUND_CONSTANTS: List[bytes] = _build_constants()


def key_schedule(key: bytes) -> List[bytes]:
    """Разложение ключа в 10 раундовых ключей K_1..K_10."""
    if len(key) != KEY_SIZE:
        raise ValueError("Key must be 32 bytes")
    k1 = bytearray(key[:16])
    k2 = bytearray(key[16:])
    round_keys: List[bytes] = [bytes(k1), bytes(k2)]
    for r in range(4):
        for j in range(8):
            c = _ROUND_CONSTANTS[r * 8 + j]
            k1_old = bytes(k1)
            t = bytearray(k1)
            _xor_block(t, c)
            _s_apply(t, S)
            l_transform.l_transform_reference(t)
            _xor_block(t, k2)
            k2[:] = k1_old
            k1[:] = t
        round_keys.append(bytes(k1))
        round_keys.append(bytes(k2))
    return round_keys  # [K1, K2, K3, K4, ..., K10] — 10 ключей


def _encrypt_block_reference(block: bytearray, round_keys: List[bytes]) -> None:
    """Шифрование блока: 9 раундов LSX[K_i], затем X[K_10]."""
    for r in range(9):
        _xor_block(block, round_keys[r])
        _s_apply(block, S)
        l_transform.l_transform_reference(block)
    _xor_block(block, round_keys[9])


def _decrypt_block_reference(block: bytearray, round_keys: List[bytes]) -> None:
    """Расшифрование: D = X[K_10] L^(-1) S^(-1) X[K_9] ... X[K_1]. (L S)^{-1} = L^{-1} затем S^{-1}."""
    for r in range(9):
        _xor_block(block, round_keys[9 - r])
        l_transform.l_inverse_transform_reference(block)
        _s_apply(block, S_INV)
    _xor_block(block, round_keys[0])


def _encrypt_block_matrix(block: bytearray, round_keys: List[bytes]) -> None:
    for r in range(9):
        _xor_block(block, round_keys[r])
        _s_apply(block, S)
        l_transform.l_transform_matrix(block)
    _xor_block(block, round_keys[9])


def _decrypt_block_matrix(block: bytearray, round_keys: List[bytes]) -> None:
    for r in range(9):
        _xor_block(block, round_keys[9 - r])
        l_transform.l_inverse_transform_matrix(block)
        _s_apply(block, S_INV)
    _xor_block(block, round_keys[0])


def _encrypt_block_mi(block: bytearray, round_keys: List[bytes]) -> None:
    for r in range(9):
        _xor_block(block, round_keys[r])
        _s_apply(block, S)
        l_transform.l_transform_mi_tables(block)
    _xor_block(block, round_keys[9])


def _decrypt_block_mi(block: bytearray, round_keys: List[bytes]) -> None:
    for r in range(9):
        _xor_block(block, round_keys[9 - r])
        l_transform.l_inverse_transform_mi_tables(block)
        _s_apply(block, S_INV)
    _xor_block(block, round_keys[0])


# --- Fast-реализация: int XOR + SL-таблицы + bytes.translate ---

_S_INV_TRANSLATE = tables.S_INV_TRANSLATE


def _encrypt_block_fast(
    block: bytearray,
    round_keys_int: List[int],
    sl_int: List[List[int]],
) -> None:
    """Шифрование блока: SL-таблицы с int XOR. ~19 ops/раунд вместо ~272."""
    b_int = int.from_bytes(block, "big")
    sl0, sl1, sl2, sl3 = sl_int[0], sl_int[1], sl_int[2], sl_int[3]
    sl4, sl5, sl6, sl7 = sl_int[4], sl_int[5], sl_int[6], sl_int[7]
    sl8, sl9, sl10, sl11 = sl_int[8], sl_int[9], sl_int[10], sl_int[11]
    sl12, sl13, sl14, sl15 = sl_int[12], sl_int[13], sl_int[14], sl_int[15]
    for r in range(9):
        b_int ^= round_keys_int[r]
        b = b_int.to_bytes(16, "big")
        b_int = (
            sl0[b[0]] ^ sl1[b[1]] ^ sl2[b[2]] ^ sl3[b[3]]
            ^ sl4[b[4]] ^ sl5[b[5]] ^ sl6[b[6]] ^ sl7[b[7]]
            ^ sl8[b[8]] ^ sl9[b[9]] ^ sl10[b[10]] ^ sl11[b[11]]
            ^ sl12[b[12]] ^ sl13[b[13]] ^ sl14[b[14]] ^ sl15[b[15]]
        )
    b_int ^= round_keys_int[9]
    block[:] = b_int.to_bytes(16, "big")


def _decrypt_block_fast(
    block: bytearray,
    round_keys_int: List[int],
    l_inv_int: List[List[int]],
) -> None:
    """Дешифрование блока: L^(-1) int-таблицы + bytes.translate для S^(-1)."""
    b_int = int.from_bytes(block, "big")
    li0, li1, li2, li3 = l_inv_int[0], l_inv_int[1], l_inv_int[2], l_inv_int[3]
    li4, li5, li6, li7 = l_inv_int[4], l_inv_int[5], l_inv_int[6], l_inv_int[7]
    li8, li9, li10, li11 = l_inv_int[8], l_inv_int[9], l_inv_int[10], l_inv_int[11]
    li12, li13, li14, li15 = l_inv_int[12], l_inv_int[13], l_inv_int[14], l_inv_int[15]
    for r in range(9):
        b_int ^= round_keys_int[9 - r]
        b = b_int.to_bytes(16, "big")
        acc = (
            li0[b[0]] ^ li1[b[1]] ^ li2[b[2]] ^ li3[b[3]]
            ^ li4[b[4]] ^ li5[b[5]] ^ li6[b[6]] ^ li7[b[7]]
            ^ li8[b[8]] ^ li9[b[9]] ^ li10[b[10]] ^ li11[b[11]]
            ^ li12[b[12]] ^ li13[b[13]] ^ li14[b[14]] ^ li15[b[15]]
        )
        b_int = int.from_bytes(
            acc.to_bytes(16, "big").translate(_S_INV_TRANSLATE), "big"
        )
    b_int ^= round_keys_int[0]
    block[:] = b_int.to_bytes(16, "big")


class Kuznyechik:
    """Шифр «Кузнечик» с выбором реализации L (reference / matrix / mi_tables)."""

    def __init__(
        self,
        key: bytes,
        use_matrix_l: bool = False,
        use_mi_tables: bool = False,
        use_fast: bool = False,
    ):
        self._round_keys = key_schedule(key)
        self._fast = use_fast
        if use_fast:
            self._round_keys_int = [
                int.from_bytes(k, "big") for k in self._round_keys
            ]
            self._sl_int = l_transform.get_sl_int_tables()
            self._l_inv_int = l_transform.get_l_inv_int_tables()
        elif use_mi_tables:
            self._encrypt = _encrypt_block_mi
            self._decrypt = _decrypt_block_mi
        elif use_matrix_l:
            self._encrypt = _encrypt_block_matrix
            self._decrypt = _decrypt_block_matrix
        else:
            self._encrypt = _encrypt_block_reference
            self._decrypt = _decrypt_block_reference

    def encrypt_block(self, block: bytearray) -> None:
        if self._fast:
            _encrypt_block_fast(block, self._round_keys_int, self._sl_int)
        else:
            self._encrypt(block, self._round_keys)

    def decrypt_block(self, block: bytearray) -> None:
        if self._fast:
            _decrypt_block_fast(block, self._round_keys_int, self._l_inv_int)
        else:
            self._decrypt(block, self._round_keys)


