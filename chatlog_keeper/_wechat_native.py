"""Optional Linux snapshot accelerator. Only load the package-local library."""
import ctypes
from functools import lru_cache
import hashlib
from pathlib import Path
import sys

# Linux synthetic cold-reader sweep and rationale: docs/wechat-costs.md.
WAL_BATCH_MIN_FRAMES = 1024


@lru_cache(maxsize=1)
def backend():
    if sys.platform != "linux":
        return None
    try:
        lib = ctypes.CDLL(str(Path(__file__).resolve().parent / "scripts/libchatlog_wechat_decrypt.so"))
        ptr = ctypes.c_void_p
        lib.wechat_stream_v1.argtypes = [ctypes.c_int, ctypes.c_int, ptr, ptr, ctypes.c_uint32]
        lib.wechat_stream_v1.restype = ctypes.c_int64
        lib.wechat_kdf_v1.argtypes = [ptr, ptr, ptr]
        lib.wechat_kdf_v1.restype = ctypes.c_int
        lib.wal_checksum_v1.argtypes = [ptr, ctypes.c_size_t, ctypes.c_bool, ctypes.c_uint32, ctypes.c_uint32]
        lib.wal_checksum_v1.restype = ctypes.c_uint64
        # Libraries shipped before the batch ABI still accelerate main pages.
        if hasattr(lib, "wechat_wal_batch_v1"):
            lib.wechat_wal_batch_v1.argtypes = [ptr, ctypes.c_size_t, ptr, ptr, ctypes.c_bool]
            lib.wechat_wal_batch_v1.restype = ctypes.c_int
        return lib
    except (AttributeError, OSError):
        return None


def derive_password(key, salt):
    lib = backend()
    if lib is None:
        return hashlib.pbkdf2_hmac("sha512", key, salt, 256000, dklen=32)
    if len(key) != 32 or len(salt) != 16:
        raise ValueError("invalid WeChat KDF input size")
    result = ctypes.create_string_buffer(32)
    try:
        if lib.wechat_kdf_v1(bytes(key), salt, result):
            raise ValueError("native WeChat KDF failed")
        return result.raw
    finally:
        ctypes.memset(result, 0, 32)


def wal_batch_decryptor(frames, key, mac):
    if frames < WAL_BATCH_MIN_FRAMES:
        return None
    batch = getattr(backend(), "wechat_wal_batch_v1", None)
    if batch is None:
        return None
    if len(key) != 32 or len(mac) != 32:
        raise ValueError("invalid WeChat WAL key size")

    def transform(buf, apply):
        count, remainder = divmod(len(buf), 24 + 4096)
        if remainder or not 1 <= count <= 256:
            raise ValueError("invalid WeChat WAL batch size")
        address = ctypes.addressof(ctypes.c_char.from_buffer(buf))
        return batch(address, count, key, mac, apply) == 0

    return transform
