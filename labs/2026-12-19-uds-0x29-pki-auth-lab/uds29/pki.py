"""Minimal offline PKI for the UDS 0x29 APCE lab.

* ECDSA P-256 keys, SHA-256 signatures (``cryptography`` library).
* Root CA -> Intermediate CA ("Diagnostic CA") -> leaf tester certificates.
* Leaf certificates carry a lab-defined role extension (OID 1.3.6.1.4.1.55555.1.1)
  and a diagnostic-authentication EKU (OID 1.3.6.1.4.1.55555.2.1).
* Revocation uses real X.509 CRLs signed by the issuing CA.

Nothing here is production PKI guidance: it is a small, deterministic
test PKI that lets the lab exercise every certificate verification branch.
"""

from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field
from typing import Iterable, Optional

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier

from .constants import NRC, ROLE_EXTENSION_OID, Role, UDS29_AUTH_EKU_OID, UDS29_ECU_EKU_OID

EC_CURVE = ec.SECP256R1()
ROLE_OID = ObjectIdentifier(ROLE_EXTENSION_OID)
AUTH_EKU_OID = ObjectIdentifier(UDS29_AUTH_EKU_OID)
ORG_NAME = "AutoSecLab"


def utcnow() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def generate_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(EC_CURVE)


def cert_to_der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def private_key_to_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _subject(common_name: str, org: str = ORG_NAME) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )


@dataclass
class CertificateBundle:
    """A leaf certificate together with the private key and issuer chain."""

    certificate: x509.Certificate
    private_key: ec.EllipticCurvePrivateKey
    chain: list[x509.Certificate] = field(default_factory=list)  # issuer -> root
    label: str = ""

    @property
    def der(self) -> bytes:
        return cert_to_der(self.certificate)

    @property
    def role(self) -> Optional[Role]:
        return get_role(self.certificate)

    def public_only(self) -> "PublicCertificate":
        """What an attacker can legitimately see on the wire: the certificate alone."""
        return PublicCertificate(certificate=self.certificate, chain=list(self.chain), label=self.label)


@dataclass
class PublicCertificate:
    """Certificate without its private key (public information)."""

    certificate: x509.Certificate
    chain: list[x509.Certificate] = field(default_factory=list)
    label: str = ""

    @property
    def der(self) -> bytes:
        return cert_to_der(self.certificate)

    @property
    def role(self) -> Optional[Role]:
        return get_role(self.certificate)


# ---------------------------------------------------------------------------
# Issuance
# ---------------------------------------------------------------------------


def _issue_certificate(
    *,
    subject_name: str,
    subject_key,
    issuer_cert: Optional[x509.Certificate],
    issuer_key,
    not_before: _dt.datetime,
    not_after: _dt.datetime,
    serial: int,
    is_ca: bool,
    extensions: list[tuple[x509.ExtensionType, bool]],
) -> x509.Certificate:
    issuer_name = issuer_cert.subject if issuer_cert is not None else _subject(subject_name)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_subject(subject_name))
        .issuer_name(issuer_name)
        .public_key(subject_key.public_key())
        .serial_number(serial)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )
    for ext, critical in extensions:
        builder = builder.add_extension(ext, critical=critical)
    signer_key = issuer_key if issuer_key is not None else subject_key
    return builder.sign(signer_key, hashes.SHA256())


def issue_root_ca(
    common_name: str = "AutoSecLab Root CA",
    *,
    key: Optional[ec.EllipticCurvePrivateKey] = None,
    serial: int = 1,
    not_before: Optional[_dt.datetime] = None,
    not_after: Optional[_dt.datetime] = None,
) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    key = key or generate_key()
    now = utcnow()
    not_before = not_before or (now - _dt.timedelta(days=30))
    not_after = not_after or (now + _dt.timedelta(days=3650))
    cert = _issue_certificate(
        subject_name=common_name,
        subject_key=key,
        issuer_cert=None,
        issuer_key=key,
        not_before=not_before,
        not_after=not_after,
        serial=serial,
        is_ca=True,
        extensions=[
            (x509.BasicConstraints(ca=True, path_length=2), True),
            (x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                           data_encipherment=False, key_agreement=False, key_cert_sign=True,
                           crl_sign=True, encipher_only=False, decipher_only=False), True),
            (x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False),
        ],
    )
    return cert, key


def issue_intermediate_ca(
    common_name: str,
    issuer_cert: x509.Certificate,
    issuer_key: ec.EllipticCurvePrivateKey,
    *,
    key: Optional[ec.EllipticCurvePrivateKey] = None,
    serial: int = 2,
    not_before: Optional[_dt.datetime] = None,
    not_after: Optional[_dt.datetime] = None,
) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    key = key or generate_key()
    now = utcnow()
    not_before = not_before or (now - _dt.timedelta(days=30))
    not_after = not_after or (now + _dt.timedelta(days=3650))
    cert = _issue_certificate(
        subject_name=common_name,
        subject_key=key,
        issuer_cert=issuer_cert,
        issuer_key=issuer_key,
        not_before=not_before,
        not_after=not_after,
        serial=serial,
        is_ca=True,
        extensions=[
            (x509.BasicConstraints(ca=True, path_length=0), True),
            (x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                           data_encipherment=False, key_agreement=False, key_cert_sign=True,
                           crl_sign=True, encipher_only=False, decipher_only=False), True),
            (x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False),
            (x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False),
        ],
    )
    return cert, key


def issue_self_signed_certificate(
    common_name: str,
    role: Optional[Role],
    *,
    not_before: Optional[_dt.datetime] = None,
    not_after: Optional[_dt.datetime] = None,
    key: Optional[ec.EllipticCurvePrivateKey] = None,
    serial: int = 0xE001,
    label: str = "",
) -> CertificateBundle:
    """Mint a self-signed leaf certificate (what an attacker without a real CA can do)."""
    key = key or generate_key()
    now = utcnow()
    not_before = not_before or (now - _dt.timedelta(days=1))
    not_after = not_after or (now + _dt.timedelta(days=30))
    extensions: list[tuple[x509.ExtensionType, bool]] = [
        (x509.BasicConstraints(ca=False, path_length=None), True),
        (x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                       data_encipherment=False, key_agreement=False, key_cert_sign=False,
                       crl_sign=False, encipher_only=False, decipher_only=False), True),
        (x509.ExtendedKeyUsage([AUTH_EKU_OID]), False),
        (x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False),
    ]
    if role is not None:
        extensions.append((x509.UnrecognizedExtension(ROLE_OID, role.value.encode("utf-8")), False))
    cert = _issue_certificate(
        subject_name=common_name,
        subject_key=key,
        issuer_cert=None,      # self-issued
        issuer_key=None,       # self-signed
        not_before=not_before,
        not_after=not_after,
        serial=serial,
        is_ca=False,
        extensions=extensions,
    )
    return CertificateBundle(certificate=cert, private_key=key, chain=[], label=label or common_name)


def issue_leaf_certificate(
    common_name: str,
    role: Optional[Role],
    issuer_cert: x509.Certificate,
    issuer_key: ec.EllipticCurvePrivateKey,
    *,
    not_before: Optional[_dt.datetime] = None,
    not_after: Optional[_dt.datetime] = None,
    key: Optional[ec.EllipticCurvePrivateKey] = None,
    serial: int = 100,
    include_role_extension: bool = True,
    include_eku: bool = True,
    eku_oid: Optional[str] = None,
    is_ca: bool = False,
    include_key_usage: bool = True,
    chain: Optional[list[x509.Certificate]] = None,
    label: str = "",
) -> CertificateBundle:
    """Issue an end-entity tester certificate.

    Optional ``include_*`` / ``is_ca`` switches let tests mint deliberately
    malformed or over-scoped certificates without patching the library.
    """
    key = key or generate_key()
    now = utcnow()
    not_before = not_before or (now - _dt.timedelta(days=1))
    not_after = not_after or (now + _dt.timedelta(days=30))

    extensions: list[tuple[x509.ExtensionType, bool]] = [
        (x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None), True),
        (x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False),
        (x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False),
    ]
    if include_key_usage:
        extensions.append(
            (
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=is_ca,
                    crl_sign=is_ca,
                    encipher_only=False,
                    decipher_only=False,
                ),
                True,
            )
        )
    if include_eku:
        extensions.append((x509.ExtendedKeyUsage([ObjectIdentifier(eku_oid or UDS29_AUTH_EKU_OID)]), False))
    if include_role_extension and role is not None:
        extensions.append(
            (
                x509.UnrecognizedExtension(
                    ROLE_OID,
                    role.value.encode("utf-8"),  # lab encoding: raw UTF-8 role name
                ),
                False,
            )
        )

    cert = _issue_certificate(
        subject_name=common_name,
        subject_key=key,
        issuer_cert=issuer_cert,
        issuer_key=issuer_key,
        not_before=not_before,
        not_after=not_after,
        serial=serial,
        is_ca=is_ca,
        extensions=extensions,
    )
    return CertificateBundle(
        certificate=cert,
        private_key=key,
        chain=list(chain) if chain is not None else [issuer_cert],
        label=label or common_name,
    )


def make_crl(
    issuer_cert: x509.Certificate,
    issuer_key: ec.EllipticCurvePrivateKey,
    revoked_serials: Iterable[int],
    *,
    this_update: Optional[_dt.datetime] = None,
    next_update: Optional[_dt.datetime] = None,
) -> x509.CertificateRevocationList:
    now = utcnow()
    this_update = this_update or (now - _dt.timedelta(minutes=5))
    next_update = next_update or (now + _dt.timedelta(days=1))
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer_cert.subject)
        .last_update(this_update)
        .next_update(next_update)
    )
    for serial in revoked_serials:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(int(serial))
            .revocation_date(this_update)
            .build()
        )
    return builder.sign(issuer_key, hashes.SHA256())


# ---------------------------------------------------------------------------
# Certificate inspection helpers
# ---------------------------------------------------------------------------


def get_role(cert: x509.Certificate) -> Optional[Role]:
    try:
        ext = cert.extensions.get_extension_for_oid(ROLE_OID)
    except x509.ExtensionNotFound:
        return None
    raw = ext.value.value
    try:
        role = Role(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if role is Role.UNAUTHENTICATED:
        return None
    return role


def sign(key: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    return key.sign(bytes(message), ec.ECDSA(hashes.SHA256()))


def verify_signature(cert_or_pubkey, message: bytes, signature: bytes) -> bool:
    pub = cert_or_pubkey.public_key() if isinstance(cert_or_pubkey, x509.Certificate) else cert_or_pubkey
    try:
        pub.verify(bytes(signature), bytes(message), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------------------------------------------------------------------------
# Trust store + verification
# ---------------------------------------------------------------------------


class CertificateVerifyError(Exception):
    """Certificate verification failed with a specific UDS NRC."""

    def __init__(self, nrc: NRC, detail: str):
        self.nrc = nrc
        self.detail = detail
        super().__init__(f"{nrc.name} (0x{int(nrc):02X}): {detail}")


@dataclass
class TrustStore:
    """What one ECU pins at manufacturing time."""

    root_cas: list[x509.Certificate] = field(default_factory=list)
    intermediates: list[x509.Certificate] = field(default_factory=list)
    crls: list[x509.CertificateRevocationList] = field(default_factory=list)

    def add_root(self, cert: x509.Certificate) -> "TrustStore":
        self.root_cas.append(cert)
        return self

    def add_intermediate(self, cert: x509.Certificate) -> "TrustStore":
        self.intermediates.append(cert)
        return self

    def add_crl(self, crl: x509.CertificateRevocationList) -> "TrustStore":
        # Replace an older CRL from the same issuer
        self.crls = [c for c in self.crls if c.issuer != crl.issuer] + [crl]
        return self


def _verify_chain_of_trust(
    leaf: x509.Certificate,
    trust_store: TrustStore,
    now: _dt.datetime,
    check_validity: bool,
) -> list[x509.Certificate]:
    root_ders = {cert_to_der(c) for c in trust_store.root_cas}
    chain: list[x509.Certificate] = [leaf]
    current = leaf

    if cert_to_der(leaf) in root_ders:
        return chain

    for _depth in range(5):
        candidates = [c for c in (trust_store.intermediates + trust_store.root_cas) if c.subject == current.issuer]
        if not candidates:
            raise CertificateVerifyError(
                NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_CHAIN_OF_TRUST,
                f"issuer '{current.issuer.rfc4514_string()}' is not a trusted CA",
            )
        issuer = None
        for cand in candidates:
            try:
                current.verify_directly_issued_by(cand)
                issuer = cand
                break
            except Exception:
                continue
        if issuer is None:
            raise CertificateVerifyError(
                NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_SIGNATURE,
                "certificate signature does not verify under its issuer's public key",
            )
        if check_validity:
            if now < issuer.not_valid_before_utc or now > issuer.not_valid_after_utc:
                raise CertificateVerifyError(
                    NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_TIME_PERIOD,
                    "issuer certificate is outside its validity period",
                )
        chain.append(issuer)
        if cert_to_der(issuer) in root_ders:
            return chain
        current = issuer
    raise CertificateVerifyError(
        NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_CHAIN_OF_TRUST,
        "certificate chain exceeds the maximum allowed depth",
    )


def _check_revocation(chain: list[x509.Certificate], trust_store: TrustStore, now: _dt.datetime) -> None:
    """Revocation check against CRLs issued by the certificate's issuer.

    Fail closed for the leaf certificate: no fresh CRL from the issuing CA is a
    verification failure. Intermediate CAs are checked only when a CRL exists
    for their issuer (the lab root issues none).
    """
    for index, cert in enumerate(chain[:-1]):
        candidate_crls = [c for c in trust_store.crls if c.issuer == cert.issuer]
        if not candidate_crls:
            if index == 0:
                raise CertificateVerifyError(
                    NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_CERTIFICATE,
                    "no revocation list available for the issuing CA (fail-closed)",
                )
            continue
        crl = candidate_crls[-1]
        # Verify the CRL signature with the issuer certificate found in the chain
        issuer = chain[index + 1]
        try:
            issuer.public_key().verify(
                crl.signature,
                crl.tbs_certlist_bytes,
                ec.ECDSA(crl.signature_hash_algorithm),
            )
        except Exception:
            raise CertificateVerifyError(
                NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_CERTIFICATE,
                "revocation list signature is invalid",
            ) from None
        if getattr(crl, "next_update_utc", None) is not None and now > crl.next_update_utc:
            raise CertificateVerifyError(
                NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_CERTIFICATE,
                "revocation list is stale (nextUpdate passed)",
            )
        revoked = {r.serial_number for r in crl}
        if cert.serial_number in revoked:
            raise CertificateVerifyError(
                NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_CERTIFICATE,
                f"certificate serial {cert.serial_number} is revoked",
            )


def verify_certificate(
    certificate_der: bytes,
    trust_store: TrustStore,
    now: Optional[_dt.datetime] = None,
    *,
    check_validity: bool = True,
    check_chain_of_trust: bool = True,
    check_usage: bool = True,
    check_revocation: bool = True,
    required_eku_oid: str = UDS29_AUTH_EKU_OID,
    require_role: bool = True,
) -> tuple[x509.Certificate, Optional[Role]]:
    """Verify a tester leaf certificate and return (certificate, role).

    Raises ``CertificateVerifyError`` carrying the ISO 14229-1 NRC that the
    ECU should answer with. The ``check_*`` switches exist so that the
    intentionally vulnerable ECU profiles can skip individual checks.
    """
    now = now or utcnow()

    # 1) Structure: must be a DER X.509 certificate
    try:
        cert = x509.load_der_x509_certificate(bytes(certificate_der))
    except Exception as exc:  # noqa: BLE001 - any parse error is a format error
        raise CertificateVerifyError(
            NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_FORMAT,
            f"certificate is not valid DER X.509: {exc}",
        ) from exc

    # 2) Validity period
    if check_validity:
        if now < cert.not_valid_before_utc:
            raise CertificateVerifyError(
                NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_TIME_PERIOD,
                "certificate is not yet valid",
            )
        if now > cert.not_valid_after_utc:
            raise CertificateVerifyError(
                NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_TIME_PERIOD,
                "certificate has expired",
            )

    # 3) Type and scope (CA bit, KeyUsage, EKU)
    if check_usage:
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound:
            bc = None
        if bc is not None and bc.ca:
            raise CertificateVerifyError(
                NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_TYPE,
                "end-entity certificate has CA BasicConstraints",
            )
        try:
            ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound:
            raise CertificateVerifyError(
                NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_SCOPE,
                "keyUsage extension is missing",
            ) from None
        if not ku.digital_signature:
            raise CertificateVerifyError(
                NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_SCOPE,
                "keyUsage does not allow digitalSignature (needed for proof of ownership)",
            )
        try:
            eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except x509.ExtensionNotFound:
            raise CertificateVerifyError(
                NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_SCOPE,
                "extendedKeyUsage extension is missing",
            ) from None
        if ObjectIdentifier(required_eku_oid) not in eku:
            raise CertificateVerifyError(
                NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_SCOPE,
                "extendedKeyUsage does not include the required UDS 0x29 EKU",
            )

    # 4) Chain of trust back to a pinned root
    chain = [cert]
    if check_chain_of_trust:
        chain = _verify_chain_of_trust(cert, trust_store, now, check_validity)

    # 5) Role extension (signed by the CA as part of the certificate)
    role = get_role(cert)
    if require_role and role is None:
        raise CertificateVerifyError(
            NRC.CERTIFICATE_VERIFICATION_FAILED_INVALID_CONTENT,
            "certificate does not carry a valid diagnostic role extension",
        )

    # 6) Revocation (CRL issued by the intermediate CA)
    if check_revocation and check_chain_of_trust:
        _check_revocation(chain, trust_store, now)

    return cert, role
