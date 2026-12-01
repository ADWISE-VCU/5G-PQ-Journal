"""
pyoqs.py - minimal ctypes binding to liboqs signatures (keypair / sign / verify).

liboqs.so is looked up in the running Python's environment (<prefix>/lib) first,
then on the normal library path. build_oqs.sh installs it there.
"""
import ctypes
import ctypes.util
import os
import sys

# folder/label name -> liboqs algorithm name
NAMES = {
    "mldsa44": "ML-DSA-44",
    "mldsa65": "ML-DSA-65",
    "falcon512": "Falcon-512",
    "slh-dsa-sha2-128f": "SLH_DSA_PURE_SHA2_128F",
    "slh-dsa-sha2-128s": "SLH_DSA_PURE_SHA2_128S",
}


def _load():
    cands = [os.environ.get("LIBOQS_PATH", ""), os.path.join(sys.prefix, "lib", "liboqs.so"),
             ctypes.util.find_library("oqs") or ""]
    for c in cands:
        if not c or (os.sep in c and not os.path.exists(c)):
            continue
        try:
            return ctypes.CDLL(c)
        except OSError:
            continue
    raise OSError("liboqs.so not found; run build_oqs.sh or set LIBOQS_PATH")


_lib = _load()
_FN = ctypes.c_void_p


class _SIG(ctypes.Structure):
    _fields_ = [("method_name", ctypes.c_char_p), ("alg_version", ctypes.c_char_p),
                ("claimed_nist_level", ctypes.c_uint8), ("euf_cma", ctypes.c_bool),
                ("suf_cma", ctypes.c_bool), ("sig_with_ctx_support", ctypes.c_bool),
                ("length_public_key", ctypes.c_size_t), ("length_secret_key", ctypes.c_size_t),
                ("length_signature", ctypes.c_size_t),
                ("keypair", _FN), ("sign", _FN), ("sign_with_ctx_str", _FN),
                ("verify", _FN), ("verify_with_ctx_str", _FN)]


_lib.OQS_SIG_new.restype = ctypes.POINTER(_SIG)
_lib.OQS_SIG_new.argtypes = [ctypes.c_char_p]
_lib.OQS_SIG_free.argtypes = [ctypes.POINTER(_SIG)]
_lib.OQS_SIG_keypair.argtypes = [ctypes.POINTER(_SIG), ctypes.c_char_p, ctypes.c_char_p]
_lib.OQS_SIG_sign.argtypes = [ctypes.POINTER(_SIG), ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t),
                              ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
_lib.OQS_SIG_verify.argtypes = [ctypes.POINTER(_SIG), ctypes.c_char_p, ctypes.c_size_t,
                                ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
_lib.OQS_MEM_cleanse.argtypes = [ctypes.c_void_p, ctypes.c_size_t]


class Sig:
    def __init__(self, alg):
        name = NAMES.get(alg, alg)
        p = _lib.OQS_SIG_new(name.encode())
        if not p:
            raise ValueError("liboqs does not offer %r" % name)
        self._p = p
        self.alg = alg
        self.name = name
        s = p.contents
        self.pk_len, self.sk_len, self.sig_len = s.length_public_key, s.length_secret_key, s.length_signature
        self.version = (s.alg_version or b"").decode()

    def __del__(self):
        try:
            _lib.OQS_SIG_free(self._p)
        except Exception:
            pass

    def keypair(self):
        pk = ctypes.create_string_buffer(self.pk_len)
        sk = ctypes.create_string_buffer(self.sk_len)
        if _lib.OQS_SIG_keypair(self._p, pk, sk) != 0:
            raise RuntimeError("keypair failed")
        out = (pk.raw, sk.raw)
        _lib.OQS_MEM_cleanse(sk, self.sk_len)
        return out

    def sign(self, msg, sk):
        """sk: bytes or a ctypes buffer (the TPM key store passes a buffer it wipes itself)."""
        sig = ctypes.create_string_buffer(self.sig_len)
        n = ctypes.c_size_t(self.sig_len)
        if _lib.OQS_SIG_sign(self._p, sig, ctypes.byref(n), msg, len(msg), sk) != 0:
            raise RuntimeError("sign failed")
        return sig.raw[:n.value]

    def verify(self, msg, sig, pk):
        return _lib.OQS_SIG_verify(self._p, msg, len(msg), sig, len(sig), pk) == 0


def cleanse(buf):
    """Overwrite a ctypes buffer in place (OQS_MEM_cleanse cannot be optimised away)."""
    _lib.OQS_MEM_cleanse(buf, ctypes.sizeof(buf))
