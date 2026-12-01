#!/usr/bin/env python3
"""
tpm_keystore.py - TPM 2.0 custody of PQ private keys (reviewer comments 9-11).

What is protected and how
-------------------------
  * A 32-byte key-encryption key (KEK) is SEALED in a TPM keyedhash object
    (fixedTPM | fixedParent, child of a persistent ECC P-256 storage key).
    Optional PCR policy: unsealing is only possible while the selected PCRs hold
    the values they had at sealing time.
  * The PQ private key is encrypted with AES-256-GCM under the KEK
    (AAD binds algorithm and public key) and kept on disk.
  * Per handshake: load sealed object -> (policy session) -> TPM2_Unseal over an
    encrypted, salted session (the KEK never crosses the TPM bus in clear) ->
    AES-GCM decrypt into a mutable buffer -> PQ sign -> overwrite KEK and key.

Guarantee (stated precisely, as the reviewer asked):
  * offline extraction (stolen disk, copied files, other machine): protected -
    the blob only opens on this TPM, and only in the sealed PCR state.
  * live host compromise with root while the device runs: NOT protected - the
    key is in host memory for the duration of one signature, and malware can
    ask the TPM to unseal. This is hardware-bound STORAGE, not hardware-isolated
    signing (TPM 2.0 cannot execute ML-DSA / Falcon / SLH-DSA).

TCTI (which TPM): environment PQ_TPM_TCTI, e.g.
  device:/dev/tpmrm0                    hardware TPM via the kernel resource manager
  mssim:host=127.0.0.1,port=2321        IBM TPM simulator (tpm_server)
  swtpm:host=127.0.0.1,port=2321        swtpm simulator

CLI:
  python tpm_keystore.py info
  python tpm_keystore.py protect --in certs/hybrid/X/client.pqkey [--pcrs sha256:7] [--with-ak]
  python tpm_keystore.py sign-test --key certs/hybrid/X/client.pqkey
"""
import argparse
import base64
import ctypes
import ctypes.util
import hashlib
import json
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("TSS2_LOG", "all+NONE")      # TSS prints expected errors (e.g. first SRK lookup) otherwise

# ------------------------------------------------------------------ libraries
def _cdll(names):
    for n in names:
        try:
            return ctypes.CDLL(n)
        except OSError:
            continue
    raise OSError("TPM2 software stack not found (%s). Install tpm2-tools / libtss2." % names[0])


_esys = _cdll(["libtss2-esys.so.0", "libtss2-esys.so"])
_mu = _cdll(["libtss2-mu.so.0", "libtss2-mu.so"])
_ldr = _cdll(["libtss2-tctildr.so.0", "libtss2-tctildr.so"])
try:
    _rcl = _cdll(["libtss2-rc.so.0", "libtss2-rc.so"])
    _rcl.Tss2_RC_Decode.restype = ctypes.c_char_p
    _rcl.Tss2_RC_Decode.argtypes = [ctypes.c_uint32]
except OSError:
    _rcl = None

VP, U8, U16, U32, SZ = ctypes.c_void_p, ctypes.c_uint8, ctypes.c_uint16, ctypes.c_uint32, ctypes.c_size_t
PVP, PU32 = ctypes.POINTER(VP), ctypes.POINTER(U32)

ESYS_TR_NONE, ESYS_TR_PASSWORD, ESYS_TR_RH_OWNER = 0xFFF, 0x0FF, 0x101
TPM2_RC_INITIALIZE = 0x100
SRK_HANDLE = int(os.environ.get("PQ_TPM_SRK_HANDLE", "0x81000A01"), 16)

# attribute bits (TPMA_OBJECT)
FIXED_TPM, FIXED_PARENT, SENS_ORIGIN, USER_WITH_AUTH = 1 << 1, 1 << 4, 1 << 5, 1 << 6
NO_DA, RESTRICTED, DECRYPT, SIGN = 1 << 10, 1 << 16, 1 << 17, 1 << 18
ALG_ECC, ALG_KEYEDHASH, ALG_SHA256, ALG_AES, ALG_CFB, ALG_NULL, ALG_ECDSA = (
    0x0023, 0x0008, 0x000B, 0x0006, 0x0043, 0x0010, 0x0018)
CURVE_P256 = 0x0003

_proto = {
    "Esys_Initialize": [PVP, VP, VP],
    "Esys_Finalize": [PVP],
    "Esys_Free": [VP],
    "Esys_Startup": [VP, U16],
    "Esys_GetRandom": [VP, U32, U32, U32, U16, PVP],
    "Esys_CreatePrimary": [VP, U32, U32, U32, U32, VP, VP, VP, VP, PU32, PVP, PVP, PVP, PVP],
    "Esys_Create": [VP, U32, U32, U32, U32, VP, VP, VP, VP, PVP, PVP, PVP, PVP, PVP],
    "Esys_Load": [VP, U32, U32, U32, U32, VP, VP, PU32],
    "Esys_Unseal": [VP, U32, U32, U32, U32, PVP],
    "Esys_FlushContext": [VP, U32],
    "Esys_EvictControl": [VP, U32, U32, U32, U32, U32, U32, PU32],
    "Esys_TR_FromTPMPublic": [VP, U32, U32, U32, U32, PU32],
    "Esys_TR_Close": [VP, PU32],
    "Esys_StartAuthSession": [VP, U32, U32, U32, U32, U32, VP, U8, VP, U16, PU32],
    "Esys_TRSess_SetAttributes": [VP, U32, U8, U8],
    "Esys_PolicyPCR": [VP, U32, U32, U32, U32, VP, VP],
    "Esys_PolicyGetDigest": [VP, U32, U32, U32, U32, PVP],
    "Esys_Certify": [VP, U32, U32, U32, U32, U32, VP, VP, PVP, PVP],
    "Esys_PCR_Extend": [VP, U32, U32, U32, U32, VP],
    "Esys_PCR_Reset": [VP, U32, U32, U32, U32],
    "Esys_GetCapability": [VP, U32, U32, U32, U32, U32, U32, ctypes.POINTER(U8), PVP],
    "Esys_ReadPublic": [VP, U32, U32, U32, U32, PVP, PVP, PVP],
}
for _n, _a in _proto.items():
    f = getattr(_esys, _n)
    f.argtypes = _a
    f.restype = None if _n in ("Esys_Free", "Esys_Finalize") else U32
_ldr.Tss2_TctiLdr_Initialize.argtypes = [ctypes.c_char_p, PVP]
_ldr.Tss2_TctiLdr_Initialize.restype = U32
_ldr.Tss2_TctiLdr_Finalize.argtypes = [PVP]


class TPMError(Exception):
    def __init__(self, where, rc):
        self.rc = rc
        txt = _rcl.Tss2_RC_Decode(rc).decode() if _rcl else ""
        super().__init__("%s failed: 0x%x %s" % (where, rc, txt))


def _ck(where, rc):
    if rc:
        raise TPMError(where, rc)


# ------------------------------------------------------------------ marshalling (no C struct layouts needed)
_BUF = 16384


def mu_in(tname, data):
    """Wire bytes -> TSS C structure (opaque buffer)."""
    dest = ctypes.create_string_buffer(_BUF)
    off = SZ(0)
    f = getattr(_mu, "Tss2_MU_%s_Unmarshal" % tname)
    f.restype = U32
    _ck("unmarshal " + tname, f(data, SZ(len(data)), ctypes.byref(off), dest))
    if off.value != len(data):
        raise ValueError("trailing bytes after %s" % tname)
    return dest


def mu_out(tname, ptr, free=True):
    """TSS C structure (library-allocated pointer) -> wire bytes."""
    buf = ctypes.create_string_buffer(_BUF)
    off = SZ(0)
    f = getattr(_mu, "Tss2_MU_%s_Marshal" % tname)
    f.restype = U32
    _ck("marshal " + tname, f(ptr, buf, SZ(_BUF), ctypes.byref(off)))
    out = buf.raw[:off.value]
    if free and ptr:
        _esys.Esys_Free(ptr)
    return out


def b2(data):                       # TPM2B_*: u16 length + bytes
    return struct.pack(">H", len(data)) + data


def pcr_selection(spec):
    """'sha256:7,16' -> TPML_PCR_SELECTION wire bytes ('' = empty selection)."""
    if not spec:
        return struct.pack(">I", 0)
    alg, _, idx = spec.partition(":")
    if alg.lower() != "sha256":
        raise ValueError("only sha256 PCR banks are supported")
    bm = bytearray(3)
    for i in [int(x) for x in idx.split(",") if x != ""]:
        bm[i // 8] |= 1 << (i % 8)
    return struct.pack(">IHB", 1, ALG_SHA256, 3) + bytes(bm)


def tpmt_public(typ, attrs, params, unique, policy=b""):
    return struct.pack(">HHI", typ, ALG_SHA256, attrs) + b2(policy) + params + unique


SRK_TEMPLATE = tpmt_public(
    ALG_ECC, FIXED_TPM | FIXED_PARENT | SENS_ORIGIN | USER_WITH_AUTH | NO_DA | RESTRICTED | DECRYPT,
    struct.pack(">HHH", ALG_AES, 128, ALG_CFB) + struct.pack(">H", ALG_NULL) + struct.pack(">H", CURVE_P256)
    + struct.pack(">H", ALG_NULL),
    b2(b"") + b2(b""))
AK_TEMPLATE = tpmt_public(
    ALG_ECC, FIXED_TPM | FIXED_PARENT | SENS_ORIGIN | USER_WITH_AUTH | NO_DA | RESTRICTED | SIGN,
    struct.pack(">H", ALG_NULL) + struct.pack(">HH", ALG_ECDSA, ALG_SHA256) + struct.pack(">H", CURVE_P256)
    + struct.pack(">H", ALG_NULL),
    b2(b"") + b2(b""))


def sealed_template(policy):
    attrs = FIXED_TPM | FIXED_PARENT | NO_DA | (0 if policy else USER_WITH_AUTH)
    return tpmt_public(ALG_KEYEDHASH, attrs, struct.pack(">H", ALG_NULL), b2(b""), policy)


def sensitive_create(data=b""):
    inner = b2(b"") + b2(data)      # userAuth (empty), data
    return b2(inner)


def name_of(public_wire_tpm2b):
    """Name = nameAlg || SHA-256(TPMT_PUBLIC) for a TPM2B_PUBLIC in wire form."""
    pub = public_wire_tpm2b[2:]
    return struct.pack(">H", ALG_SHA256) + hashlib.sha256(pub).digest()


# ------------------------------------------------------------------ TPM session
class TPM:
    """One ESAPI context for the life of the process (as a daemon would hold it)."""

    def __init__(self, tcti=None):
        self.tcti_conf = tcti or os.environ.get("PQ_TPM_TCTI", "device:/dev/tpmrm0")
        t0 = time.perf_counter()
        self._tcti = VP()
        _ck("Tss2_TctiLdr_Initialize(%s)" % self.tcti_conf,
            _ldr.Tss2_TctiLdr_Initialize(self.tcti_conf.encode(), ctypes.byref(self._tcti)))
        self.ctx = VP()
        _ck("Esys_Initialize", _esys.Esys_Initialize(ctypes.byref(self.ctx), self._tcti, None))
        rc = _esys.Esys_Startup(self.ctx, 0x0000)                       # TPM2_SU_CLEAR
        if rc not in (0, TPM2_RC_INITIALIZE):
            raise TPMError("Esys_Startup", rc)
        self.init_ms = (time.perf_counter() - t0) * 1000

    def close(self):
        if self.ctx:
            _esys.Esys_Finalize(ctypes.byref(self.ctx))
            _ldr.Tss2_TctiLdr_Finalize(ctypes.byref(self._tcti))
            self.ctx = None

    # -- helpers
    def random(self, n):
        out = VP()
        _ck("Esys_GetRandom", _esys.Esys_GetRandom(self.ctx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, n,
                                                   ctypes.byref(out)))
        return mu_out("TPM2B_DIGEST", out)[2:]

    def flush(self, h):
        _esys.Esys_FlushContext(self.ctx, h)

    def info(self):
        """Manufacturer, vendor string, firmware - for the paper's experimental-setup table."""
        more, cap = U8(), VP()
        _ck("Esys_GetCapability", _esys.Esys_GetCapability(self.ctx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                                           6, 0x100, 64, ctypes.byref(more), ctypes.byref(cap)))
        raw = mu_out("TPMS_CAPABILITY_DATA", cap)
        n = struct.unpack(">I", raw[4:8])[0]
        props = dict(struct.unpack(">II", raw[8 + 8 * i:16 + 8 * i]) for i in range(n))
        s = lambda *ks: b"".join(struct.pack(">I", props.get(k, 0)) for k in ks).rstrip(b"\0").decode(errors="replace")
        return {"tcti": self.tcti_conf, "manufacturer": s(0x105), "vendor": s(0x106, 0x107, 0x108, 0x109),
                "firmware": "%08x.%08x" % (props.get(0x10B, 0), props.get(0x10C, 0)),
                "spec_level": props.get(0x101, 0), "spec_revision": props.get(0x102, 0) / 100.0}

    def srk(self, create=True):
        """ESYS_TR of the persistent storage key; created and made persistent on first use.
        The handle is looked up once per process (TPM2_ReadPublic) and then cached."""
        if getattr(self, "_srk", None) is not None:
            return self._srk
        self._srk = self._srk_lookup(create)
        return self._srk

    def _srk_lookup(self, create):
        h = U32()
        rc = _esys.Esys_TR_FromTPMPublic(self.ctx, SRK_HANDLE, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                         ctypes.byref(h))
        if rc == 0:
            return h.value
        if not create:
            raise TPMError("loading persistent storage key 0x%08x" % SRK_HANDLE, rc)
        prim = U32()
        o1, o2, o3, o4 = VP(), VP(), VP(), VP()
        _ck("Esys_CreatePrimary", _esys.Esys_CreatePrimary(
            self.ctx, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
            mu_in("TPM2B_SENSITIVE_CREATE", sensitive_create()), mu_in("TPM2B_PUBLIC", b2(SRK_TEMPLATE)),
            mu_in("TPM2B_DATA", b2(b"")), mu_in("TPML_PCR_SELECTION", pcr_selection("")),
            ctypes.byref(prim), ctypes.byref(o1), ctypes.byref(o2), ctypes.byref(o3), ctypes.byref(o4)))
        for p in (o1, o2, o3, o4):
            _esys.Esys_Free(p)
        newh = U32()
        _ck("Esys_EvictControl", _esys.Esys_EvictControl(self.ctx, ESYS_TR_RH_OWNER, prim.value, ESYS_TR_PASSWORD,
                                                         ESYS_TR_NONE, ESYS_TR_NONE, SRK_HANDLE, ctypes.byref(newh)))
        self.flush(prim.value)
        return newh.value

    def session(self, policy, srk, encrypt=True):
        """Salted session (policy or HMAC) with response-parameter encryption."""
        sym = struct.pack(">HHH", ALG_AES, 128, ALG_CFB) if encrypt else struct.pack(">H", ALG_NULL)
        h = U32()
        _ck("Esys_StartAuthSession", _esys.Esys_StartAuthSession(
            self.ctx, srk if encrypt else ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
            None, 0x01 if policy else 0x00, mu_in("TPMT_SYM_DEF", sym), ALG_SHA256, ctypes.byref(h)))
        if encrypt:
            _ck("Esys_TRSess_SetAttributes", _esys.Esys_TRSess_SetAttributes(self.ctx, h.value, 0x40 | 0x01, 0xFF))
        return h.value

    def policy_pcr(self, sess, pcrs):
        _ck("Esys_PolicyPCR", _esys.Esys_PolicyPCR(self.ctx, sess, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                                   mu_in("TPM2B_DIGEST", b2(b"")),
                                                   mu_in("TPML_PCR_SELECTION", pcr_selection(pcrs))))

    def policy_digest(self, pcrs):
        """Digest a PCR policy over the CURRENT values of `pcrs` (trial session)."""
        h = U32()
        _ck("Esys_StartAuthSession(trial)", _esys.Esys_StartAuthSession(
            self.ctx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, None, 0x03,
            mu_in("TPMT_SYM_DEF", struct.pack(">H", ALG_NULL)), ALG_SHA256, ctypes.byref(h)))
        try:
            self.policy_pcr(h.value, pcrs)
            d = VP()
            _ck("Esys_PolicyGetDigest", _esys.Esys_PolicyGetDigest(self.ctx, h.value, ESYS_TR_NONE, ESYS_TR_NONE,
                                                                   ESYS_TR_NONE, ctypes.byref(d)))
            return mu_out("TPM2B_DIGEST", d)[2:]
        finally:
            self.flush(h.value)

    def create(self, parent, template, data=b""):
        priv, pub, o3, o4, o5 = VP(), VP(), VP(), VP(), VP()
        _ck("Esys_Create", _esys.Esys_Create(
            self.ctx, parent, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
            mu_in("TPM2B_SENSITIVE_CREATE", sensitive_create(data)), mu_in("TPM2B_PUBLIC", b2(template)),
            mu_in("TPM2B_DATA", b2(b"")), mu_in("TPML_PCR_SELECTION", pcr_selection("")),
            ctypes.byref(priv), ctypes.byref(pub), ctypes.byref(o3), ctypes.byref(o4), ctypes.byref(o5)))
        for p in (o3, o4, o5):
            _esys.Esys_Free(p)
        return mu_out("TPM2B_PRIVATE", priv), mu_out("TPM2B_PUBLIC", pub)

    def load(self, parent, priv, pub):
        h = U32()
        _ck("Esys_Load", _esys.Esys_Load(self.ctx, parent, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                                         mu_in("TPM2B_PRIVATE", priv), mu_in("TPM2B_PUBLIC", pub),
                                         ctypes.byref(h)))
        return h.value

    def unseal_into(self, obj, sess, out_buf):
        """Unseal into a caller-owned ctypes buffer; the library copy is wiped before it is freed."""
        d = VP()
        _ck("Esys_Unseal", _esys.Esys_Unseal(self.ctx, obj, sess, ESYS_TR_NONE, ESYS_TR_NONE, ctypes.byref(d)))
        try:
            size = ctypes.c_uint16.from_address(d.value).value          # TPM2B_SENSITIVE_DATA.size
            if size > ctypes.sizeof(out_buf):
                raise ValueError("unsealed data larger than buffer")
            ctypes.memmove(out_buf, d.value + 2, size)
            return size
        finally:
            ctypes.memset(d.value, 0, 2 + 256)
            _esys.Esys_Free(d)

    def certify(self, obj, ak, qualifying):
        att, sig = VP(), VP()
        _ck("Esys_Certify", _esys.Esys_Certify(self.ctx, obj, ak, ESYS_TR_PASSWORD, ESYS_TR_PASSWORD, ESYS_TR_NONE,
                                               mu_in("TPM2B_DATA", b2(qualifying)),
                                               mu_in("TPMT_SIG_SCHEME", struct.pack(">H", ALG_NULL)),
                                               ctypes.byref(att), ctypes.byref(sig)))
        return mu_out("TPM2B_ATTEST", att)[2:], mu_out("TPMT_SIGNATURE", sig)

    def pcr_extend(self, index, data=b"pq-test"):
        dv = struct.pack(">IH", 1, ALG_SHA256) + hashlib.sha256(data).digest()
        _ck("Esys_PCR_Extend", _esys.Esys_PCR_Extend(self.ctx, index, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                                                     mu_in("TPML_DIGEST_VALUES", dv)))

    def pcr_reset(self, index):
        _ck("Esys_PCR_Reset", _esys.Esys_PCR_Reset(self.ctx, index, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE))


_tpm = None


def tpm():
    global _tpm
    if _tpm is None:
        _tpm = TPM()
    return _tpm


# ------------------------------------------------------------------ key files
AAD = b"5G-PQ pqkey-tpm v1"


def protect(plain_path, out_path, pcrs="", with_ak=False, shred=False):
    """Seal a fresh KEK in the TPM, encrypt the PQ private key under it, write a pqkey-tpm-v1 file."""
    import hybrid_cert as hc
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    alg, pk, sk = hc.load_pq(plain_path)
    t = tpm()
    srk = t.srk()
    policy = t.policy_digest(pcrs) if pcrs else b""
    kek = t.random(32)
    priv, pub = t.create(srk, sealed_template(policy), kek)
    nonce = os.urandom(12)
    ct = AESGCM(kek).encrypt(nonce, sk, AAD + alg.encode() + pk)
    doc = {"format": "pqkey-tpm-v1", "alg": alg, "pk": base64.b64encode(pk).decode(),
           "tpm": {"srk_handle": "0x%08x" % SRK_HANDLE, "pcrs": pcrs, "policy": policy.hex(),
                   "sealed_public": base64.b64encode(pub).decode(), "sealed_private": base64.b64encode(priv).decode(),
                   "sealed_name": name_of(pub).hex()},
           "enc": {"aead": "AES-256-GCM", "nonce": base64.b64encode(nonce).decode(),
                   "ct": base64.b64encode(ct).decode()}}
    if with_ak:
        akpriv, akpub = t.create(srk, AK_TEMPLATE)
        doc["ak"] = {"public": base64.b64encode(akpub).decode(), "private": base64.b64encode(akpriv).decode(),
                     "public_pem": ak_public_pem(akpub)}
    tmp = out_path + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(doc, f, indent=1)
    os.replace(tmp, out_path)
    if shred and os.path.abspath(plain_path) != os.path.abspath(out_path):
        n = os.path.getsize(plain_path)
        with open(plain_path, "r+b") as f:
            f.write(os.urandom(n))
            f.flush()
            os.fsync(f.fileno())
        os.remove(plain_path)
    return doc


def load_doc(path):
    with open(path) as f:
        return json.load(f)


class Recovered:
    """PQ private key in a ctypes buffer; wipe() overwrites it."""

    def __init__(self, n):
        self.buf = ctypes.create_string_buffer(n)

    def wipe(self):
        ctypes.memset(self.buf, 0, ctypes.sizeof(self.buf))


def recover(doc, timings=None):
    """Per-handshake key recovery. Returns Recovered (caller must wipe()). Fills `timings` (ms per step)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    tm = timings if timings is not None else {}
    now = time.perf_counter
    t = tpm()
    tp = doc["tpm"]
    t0 = now()
    srk = t.srk(create=False)                                    # TR_FromTPMPublic = TPM2_ReadPublic
    t1 = now()
    obj = t.load(srk, base64.b64decode(tp["sealed_private"]), base64.b64decode(tp["sealed_public"]))
    t2 = now()
    kek = ctypes.create_string_buffer(32)
    sess = None
    try:
        sess = t.session(bool(tp["pcrs"]), srk)
        if tp["pcrs"]:
            t.policy_pcr(sess, tp["pcrs"])
        t3 = now()
        n = t.unseal_into(obj, sess, kek)
        t4 = now()
    finally:
        if sess is not None:
            t.flush(sess)
        t.flush(obj)
    t5 = now()
    if n != 32:
        ctypes.memset(kek, 0, 32)
        raise ValueError("unexpected KEK length %d" % n)
    enc = doc["enc"]
    ct = base64.b64decode(enc["ct"])
    alg, pk = doc["alg"], base64.b64decode(doc["pk"])
    out = Recovered(len(ct) - 16)
    try:
        d = Cipher(algorithms.AES(bytes(kek.raw)), modes.GCM(base64.b64decode(enc["nonce"]), ct[-16:])).decryptor()
        d.authenticate_additional_data(AAD + alg.encode() + pk)
        tmp = bytearray(len(ct) - 16 + 15)                       # mutable, so it can be wiped
        m = d.update_into(ct[:-16], tmp)
        d.finalize()                                             # raises InvalidTag on tampering
        ctypes.memmove(out.buf, (ctypes.c_char * m).from_buffer(tmp), m)
        ctypes.memset((ctypes.c_char * len(tmp)).from_buffer(tmp), 0, len(tmp))
    except Exception:
        out.wipe()
        raise
    finally:
        ctypes.memset(kek, 0, 32)
    t6 = now()
    tm.update(parent_ms=(t1 - t0) * 1e3, load_ms=(t2 - t1) * 1e3, session_ms=(t3 - t2) * 1e3,
              unseal_ms=(t4 - t3) * 1e3, flush_ms=(t5 - t4) * 1e3, decrypt_ms=(t6 - t5) * 1e3)
    return out


def sign(doc, msg, timings=None):
    """Recover -> sign -> wipe. Returns the PQ signature."""
    import pyoqs
    tm = timings if timings is not None else {}
    k = recover(doc, tm)
    t0 = time.perf_counter()
    try:
        sig = pyoqs.Sig(doc["alg"]).sign(msg, k.buf)
    finally:
        t1 = time.perf_counter()
        k.wipe()
        t2 = time.perf_counter()
    tm.update(sign_ms=(t1 - t0) * 1e3, wipe_ms=(t2 - t1) * 1e3)
    return sig


# ------------------------------------------------------------------ attestation (comment 10)
ATT_LABEL = b"5G-PQ attest v1"


def ak_public_pem(akpub_wire):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    p = akpub_wire[2:]
    # TPMT_PUBLIC: type, nameAlg, attrs, authPolicy(2+n), params(ECC: sym 2, scheme 4, curve 2, kdf 2), unique(x,y)
    off = 8
    (plen,) = struct.unpack(">H", p[off:off + 2])
    off += 2 + plen + 2 + 4 + 2 + 2
    (xl,) = struct.unpack(">H", p[off:off + 2])
    x = p[off + 2:off + 2 + xl]
    off += 2 + xl
    (yl,) = struct.unpack(">H", p[off:off + 2])
    y = p[off + 2:off + 2 + yl]
    key = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def qualifying_data(binding, pq_pk, ct):
    return hashlib.sha256(ATT_LABEL + b"\0" + binding + hashlib.sha256(pq_pk).digest()
                          + hashlib.sha256(ct).digest()).digest()


def attest(doc, binding, timings=None):
    """TPM2_Certify of the sealed KEK object by the AK, qualified by this TLS session + PQ key + blob."""
    tm = timings if timings is not None else {}
    t = tpm()
    t0 = time.perf_counter()
    srk = t.srk(create=False)
    tp, ak = doc["tpm"], doc["ak"]
    obj = t.load(srk, base64.b64decode(tp["sealed_private"]), base64.b64decode(tp["sealed_public"]))
    akh = t.load(srk, base64.b64decode(ak["private"]), base64.b64decode(ak["public"]))
    try:
        ct = base64.b64decode(doc["enc"]["ct"])
        att, sig = t.certify(obj, akh, qualifying_data(binding, base64.b64decode(doc["pk"]), ct))
    finally:
        t.flush(obj)
        t.flush(akh)
    tm["attest_ms"] = (time.perf_counter() - t0) * 1e3
    pub = base64.b64decode(tp["sealed_public"])
    return pack_fields([att, sig, pub, hashlib.sha256(ct).digest()])


def pack_fields(fields):
    return b"".join(struct.pack(">I", len(f)) + f for f in fields)


def unpack_fields(buf, n):
    out, p = [], 0
    for _ in range(n):
        (ln,) = struct.unpack(">I", buf[p:p + 4])
        out.append(buf[p + 4:p + 4 + ln])
        p += 4 + ln
    if p != len(buf):
        raise ValueError("trailing bytes in attestation")
    return out


class AttestationError(Exception):
    pass


def verify_attestation(blob, binding, pq_pk, ak_pem, expected_policy=None):
    """Server side; no TPM needed. Raises AttestationError."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    try:
        att, sig, pub, ct_hash = unpack_fields(blob, 4)
    except Exception as e:
        raise AttestationError("malformed attestation: %s" % e)
    # 1. AK signature over TPMS_ATTEST
    (alg, halg) = struct.unpack(">HH", sig[:4])
    if alg != ALG_ECDSA or halg != ALG_SHA256:
        raise AttestationError("unexpected signature scheme")
    p = 4
    (rl,) = struct.unpack(">H", sig[p:p + 2]); r = int.from_bytes(sig[p + 2:p + 2 + rl], "big"); p += 2 + rl
    (sl,) = struct.unpack(">H", sig[p:p + 2]); s = int.from_bytes(sig[p + 2:p + 2 + sl], "big")
    ak = serialization.load_pem_public_key(ak_pem.encode() if isinstance(ak_pem, str) else ak_pem)
    try:
        ak.verify(utils.encode_dss_signature(r, s), att, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise AttestationError("AK signature invalid (other device, or attestation modified)")
    # 2. TPMS_ATTEST content
    magic, typ = struct.unpack(">IH", att[:6])
    if magic != 0xFF544347 or typ != 0x8017:
        raise AttestationError("not a TPM2_Certify attestation")
    p = 6
    (ln,) = struct.unpack(">H", att[p:p + 2]); p += 2 + ln                       # qualifiedSigner
    (ln,) = struct.unpack(">H", att[p:p + 2]); extra = att[p + 2:p + 2 + ln]; p += 2 + ln
    p += 17 + 8                                                                   # clockInfo, firmwareVersion
    (ln,) = struct.unpack(">H", att[p:p + 2]); cert_name = att[p + 2:p + 2 + ln]
    # 3. freshness + binding to this TLS session, this PQ public key, this encrypted key blob
    exp = hashlib.sha256(ATT_LABEL + b"\0" + binding + hashlib.sha256(pq_pk).digest() + ct_hash).digest()
    if extra != exp:
        raise AttestationError("attestation not bound to this session / PQ key (replay or substitution)")
    # 4. the certified object is the sealed KEK object with the required properties
    if name_of(pub) != cert_name:
        raise AttestationError("sealed-object public area does not match the certified name")
    tp = pub[2:]
    attrs = struct.unpack(">I", tp[4:8])[0]
    (pl,) = struct.unpack(">H", tp[8:10])
    policy = tp[10:10 + pl]
    if struct.unpack(">H", tp[:2])[0] != ALG_KEYEDHASH or not (attrs & FIXED_TPM) or not (attrs & FIXED_PARENT):
        raise AttestationError("certified object is not a non-exportable sealed object")
    if expected_policy is not None and policy != expected_policy:
        raise AttestationError("sealed object policy differs from the enrolled PCR policy")
    return {"sealed_name": cert_name.hex(), "policy": policy.hex()}


# ------------------------------------------------------------------ CLI
def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info")
    p = sub.add_parser("protect")
    p.add_argument("--in", dest="inp", required=True)
    p.add_argument("--out", help="default: replace the input file")
    p.add_argument("--pcrs", default="", help="e.g. sha256:7  (empty = no PCR policy)")
    p.add_argument("--with-ak", action="store_true", help="also create an attestation key")
    p.add_argument("--keep-plain", action="store_true")
    e = sub.add_parser("enroll", help="add a device's AK and sealed-object policy to a server registry")
    e.add_argument("--key", required=True, help="TPM-protected .pqkey made with --with-ak")
    e.add_argument("--registry", required=True)
    s = sub.add_parser("sign-test")
    s.add_argument("--key", required=True)
    a = ap.parse_args()
    if a.cmd == "info":
        t = tpm()
        print(json.dumps(dict(t.info(), esys_init_ms=round(t.init_ms, 3)), indent=1))
    elif a.cmd == "protect":
        out = a.out or a.inp
        plain_copy = a.inp
        if out == a.inp:                                  # keep a plain copy only if asked
            plain_copy = a.inp + ".plain"
            os.replace(a.inp, plain_copy)
        doc = protect(plain_copy, out, a.pcrs, a.with_ak, shred=not a.keep_plain)
        print("protected %s (alg=%s, pcrs=%r, ak=%s); sealed object name %s" % (
            out, doc["alg"], a.pcrs, "yes" if a.with_ak else "no", doc["tpm"]["sealed_name"][:16] + "..."))
    elif a.cmd == "enroll":
        doc = load_doc(a.key)
        reg = json.load(open(a.registry)) if os.path.exists(a.registry) else {}
        kid = hashlib.sha256(base64.b64decode(doc["pk"])).hexdigest()
        reg[kid] = {"ak_pem": doc["ak"]["public_pem"], "policy": doc["tpm"]["policy"], "alg": doc["alg"]}
        json.dump(reg, open(a.registry, "w"), indent=1)
        print("enrolled PQ key %s... (AK + policy %s) into %s" % (kid[:16], doc["tpm"]["policy"][:16] or "none",
                                                                 a.registry))
    else:
        import pyoqs
        doc = load_doc(a.key)
        tm = {}
        sig = sign(doc, b"sign-test", tm)
        ok = pyoqs.Sig(doc["alg"]).verify(b"sign-test", sig, base64.b64decode(doc["pk"]))
        print("signature %s; %s" % ("verifies" if ok else "DOES NOT VERIFY",
                                    ", ".join("%s=%.2f" % kv for kv in tm.items())))


if __name__ == "__main__":
    sys.exit(main())
