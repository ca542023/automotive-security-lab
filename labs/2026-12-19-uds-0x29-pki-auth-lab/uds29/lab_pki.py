"""Builds the complete lab PKI used by the demo runner, attacks and tests.

    AutoSecLab Root CA                 (pinned in the ECU trust store)
      └─ AutoSecLab Diagnostic CA 1    (pinned in the ECU trust store)
           ├─ OEM Engineering Tester 01    role=OEM_ENGINEER   (valid)
           ├─ Dealer Diagnostic Tool 07    role=DEALER_TECH    (valid)
           ├─ Supplier Test Bench 42       role=SUPPLIER_TEST  (valid)
           ├─ Archived Engineering Laptop  role=OEM_ENGINEER   (EXPIRED)
           └─ Field Service Laptop 09      role=OEM_ENGINEER   (REVOKED in CRL)
      └─ AutoSecLab Diagnostic CA 2    (pinned)
           └─ BMS ECU 01                   ECU identity cert (EKU: uds29EcuAuth)
    Rogue CA (NOT pinned)
           └─ minted on the fly in attacks (self-signed or foreign-CA leaf)
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Optional

from cryptography import x509

from .constants import Role, UDS29_ECU_EKU_OID
from .pki import (
    CertificateBundle,
    TrustStore,
    issue_intermediate_ca,
    issue_leaf_certificate,
    issue_root_ca,
    make_crl,
    utcnow,
)


@dataclass
class LabPKI:
    now: datetime
    root_cert: x509.Certificate
    root_key: object
    diag_ca_cert: x509.Certificate
    diag_ca_key: object
    ecu_ca_cert: x509.Certificate
    ecu_ca_key: object
    rogue_ca_cert: x509.Certificate
    rogue_ca_key: object

    oem_tester: CertificateBundle
    dealer_tester: CertificateBundle
    supplier_tester: CertificateBundle
    expired_tester: CertificateBundle
    revoked_tester: CertificateBundle
    ecu_identity: CertificateBundle

    diag_crl: x509.CertificateRevocationList
    ecu_crl: x509.CertificateRevocationList
    root_crl: x509.CertificateRevocationList
    trust_store: TrustStore

    def fresh_trust_store(self) -> TrustStore:
        """A copy of the ECU trust store (same pinned anchors and CRLs)."""
        return TrustStore(
            root_cas=list(self.trust_store.root_cas),
            intermediates=list(self.trust_store.intermediates),
            crls=list(self.trust_store.crls),
        )


def build_lab_pki(now: Optional[datetime] = None, serial_base: int = 0x1000) -> LabPKI:
    now = now or utcnow()
    day = timedelta(days=1)

    # --- CA hierarchy -------------------------------------------------------
    root_cert, root_key = issue_root_ca(
        "AutoSecLab Root CA",
        serial=serial_base - 0x1000 + 1,
        not_before=now - 365 * day,
        not_after=now + 3650 * day,
    )
    diag_ca_cert, diag_ca_key = issue_intermediate_ca(
        "AutoSecLab Diagnostic CA 1",
        root_cert,
        root_key,
        serial=2,
        not_before=now - 300 * day,
        not_after=now + 1825 * day,
    )
    ecu_ca_cert, ecu_ca_key = issue_intermediate_ca(
        "AutoSecLab ECU Identity CA 1",
        root_cert,
        root_key,
        serial=3,
        not_before=now - 300 * day,
        not_after=now + 1825 * day,
    )

    # A CA that is NOT pinned in the ECU trust store (attacker-controlled).
    rogue_ca_cert, rogue_ca_key = issue_root_ca(
        "Rogue Diagnostics CA",
        key=None,
        serial=0xBAD0,
        not_before=now - 10 * day,
        not_after=now + 365 * day,
    )

    # --- Valid tester certificates -----------------------------------------
    oem_tester = issue_leaf_certificate(
        "OEM Engineering Tester 01", Role.OEM_ENGINEER, diag_ca_cert, diag_ca_key,
        not_before=now - 1 * day, not_after=now + 30 * day, serial=serial_base + 1,
        chain=[diag_ca_cert, root_cert], label="oem_tester",
    )
    dealer_tester = issue_leaf_certificate(
        "Dealer Diagnostic Tool 07", Role.DEALER_TECH, diag_ca_cert, diag_ca_key,
        not_before=now - 1 * day, not_after=now + 30 * day, serial=serial_base + 2,
        chain=[diag_ca_cert, root_cert], label="dealer_tester",
    )
    supplier_tester = issue_leaf_certificate(
        "Supplier Test Bench 42", Role.SUPPLIER_TEST, diag_ca_cert, diag_ca_key,
        not_before=now - 1 * day, not_after=now + 30 * day, serial=serial_base + 3,
        chain=[diag_ca_cert, root_cert], label="supplier_tester",
    )

    # --- Problem certificates ------------------------------------------------
    expired_tester = issue_leaf_certificate(
        "Archived Engineering Laptop 03", Role.OEM_ENGINEER, diag_ca_cert, diag_ca_key,
        not_before=now - 90 * day, not_after=now - 10 * day, serial=serial_base + 4,
        chain=[diag_ca_cert, root_cert], label="expired_tester",
    )
    revoked_tester = issue_leaf_certificate(
        "Field Service Laptop 09", Role.OEM_ENGINEER, diag_ca_cert, diag_ca_key,
        not_before=now - 1 * day, not_after=now + 30 * day, serial=serial_base + 5,
        chain=[diag_ca_cert, root_cert], label="revoked_tester",
    )

    # --- ECU identity certificate (for bidirectional APCE) ------------------
    ecu_identity = issue_leaf_certificate(
        "BMS ECU 01", None, ecu_ca_cert, ecu_ca_key,
        not_before=now - 1 * day, not_after=now + 365 * day, serial=serial_base + 0x100,
        include_role_extension=False, eku_oid=UDS29_ECU_EKU_OID,
        chain=[ecu_ca_cert, root_cert], label="ecu_identity",
    )

    # --- CRLs (signed by the issuing intermediate CA) -----------------------
    diag_crl = make_crl(
        diag_ca_cert, diag_ca_key, [revoked_tester.certificate.serial_number],
        this_update=now - timedelta(minutes=5), next_update=now + 1 * day,
    )
    ecu_crl = make_crl(
        ecu_ca_cert, ecu_ca_key, [],
        this_update=now - timedelta(minutes=5), next_update=now + 1 * day,
    )
    root_crl = make_crl(
        root_cert, root_key, [],
        this_update=now - timedelta(minutes=5), next_update=now + 1 * day,
    )

    trust_store = TrustStore()
    trust_store.add_root(root_cert)
    trust_store.add_intermediate(diag_ca_cert)
    trust_store.add_intermediate(ecu_ca_cert)
    trust_store.add_crl(diag_crl)
    trust_store.add_crl(ecu_crl)
    trust_store.add_crl(root_crl)

    return LabPKI(
        now=now,
        root_cert=root_cert, root_key=root_key,
        diag_ca_cert=diag_ca_cert, diag_ca_key=diag_ca_key,
        ecu_ca_cert=ecu_ca_cert, ecu_ca_key=ecu_ca_key,
        rogue_ca_cert=rogue_ca_cert, rogue_ca_key=rogue_ca_key,
        oem_tester=oem_tester, dealer_tester=dealer_tester, supplier_tester=supplier_tester,
        expired_tester=expired_tester, revoked_tester=revoked_tester,
        ecu_identity=ecu_identity,
        diag_crl=diag_crl, ecu_crl=ecu_crl, root_crl=root_crl,
        trust_store=trust_store,
    )


def make_ecu(pki: LabPKI, *, profile=None, name: str = "BMS ECU 01", now=None, **kwargs):
    """Create a UDS29ECU provisioned with the lab PKI's trust store and identity."""
    from .ecu import UDS29ECU

    return UDS29ECU(
        name=name,
        trust_store=pki.fresh_trust_store(),
        ecu_certificate=pki.ecu_identity,
        now=now or time.time,
        profile=profile,
        **kwargs,
    )
