"""Test PKI helper built on python-cryptography."""
import datetime, ipaddress
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization as S
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, ec

UTC = datetime.timezone.utc
def now(): return datetime.datetime(2026, 11, 30, 12, 0, 0, tzinfo=UTC)
def genkey(kind):
    if kind == "ed25519": return ed25519.Ed25519PrivateKey.generate()
    if kind == "rsa": return rsa.generate_private_key(65537, 2048)
    if kind == "p256": return ec.generate_private_key(ec.SECP256R1())
    if kind == "p384": return ec.generate_private_key(ec.SECP384R1())
def sighash(key): return None if isinstance(key, ed25519.Ed25519PrivateKey) else hashes.SHA256()
def make(subject_cn, key, issuer=None, issuer_key=None, ca=False, pathlen=None, sans=None, ips=None,
         nb=-30, na=365, eku=None, ku=None, critical_unknown=False, hash_alg=None, serial=None, bc=True):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    iname = issuer.subject if issuer is not None else name
    sk = issuer_key if issuer_key is not None else key
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(iname).public_key(key.public_key())
         .serial_number(serial or x509.random_serial_number())
         .not_valid_before(now() + datetime.timedelta(days=nb)).not_valid_after(now() + datetime.timedelta(days=na)))
    if bc: b = b.add_extension(x509.BasicConstraints(ca=ca, path_length=pathlen if ca else None), critical=True)
    if ku is not None: b = b.add_extension(ku, critical=True)
    gn = [x509.DNSName(s) for s in (sans or [])] + [x509.IPAddress(ipaddress.ip_address(i)) for i in (ips or [])]
    if gn: b = b.add_extension(x509.SubjectAlternativeName(gn), critical=False)
    if eku: b = b.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    if critical_unknown:
        b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4.5.6"), b"\x05\x00"), critical=True)
    h = hash_alg if hash_alg is not None else sighash(sk)
    return b.sign(sk, h)
def der(c): return c.public_bytes(S.Encoding.DER)
def pem(c): return c.public_bytes(S.Encoding.PEM)
def keypem(k): return k.private_bytes(S.Encoding.PEM, S.PrivateFormat.PKCS8, S.NoEncryption())
