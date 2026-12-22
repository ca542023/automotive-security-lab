"""ECU-side OTA verifier: vulnerable vs hardened (composite binding + fast-fail)."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

from .constants import DOMAIN_OTA_ECDSA, DOMAIN_OTA_MLDSA
from .package import OtaPackage, compute_composite_digest


@dataclass
class VerifyResult:
    accepted: bool
    reason: str
    ecdsa_checked: bool = False
    mldsa_checked: bool = False
    fast_failed: bool = False
    elapsed_us: float = 0.0


@dataclass
class VerifierPolicy:
    require_mldsa: bool = True
    require_composite_binding: bool = True
    enforce_anti_rollback: bool = True
    ecdsa_precheck_fast_fail: bool = True
    max_requests_per_window: int = 8
    window_s: float = 1.0


@dataclass
class EcuOtaVerifier:
    ecu_id: str
    ec_pub: ec.EllipticCurvePublicKey
    pq_pub: mldsa.MLDSA65PublicKey
    current_version: int = 10
    current_epoch: int = 1
    policy: VerifierPolicy = field(default_factory=VerifierPolicy)
    events: list[dict] = field(default_factory=list)
    _req_times: list[float] = field(default_factory=list)
    mldsa_invocations: int = 0

    def _rate_limited(self, now: float) -> bool:
        cutoff = now - self.policy.window_s
        self._req_times = [t for t in self._req_times if t >= cutoff]
        if len(self._req_times) >= self.policy.max_requests_per_window:
            return True
        self._req_times.append(now)
        return False

    def verify(self, pkg: OtaPackage, *, now: float | None = None) -> VerifyResult:
        t0 = time.perf_counter()
        ts = now if now is not None else t0

        def finish(
            accepted: bool,
            reason: str,
            *,
            ec_chk: bool = False,
            pq_chk: bool = False,
            fast_fail: bool = False,
        ) -> VerifyResult:
            dt_us = (time.perf_counter() - t0) * 1e6
            self.events.append(
                {
                    "ts": ts,
                    "ecu_id": pkg.ecu_id,
                    "version": pkg.version,
                    "epoch": pkg.security_epoch,
                    "accepted": accepted,
                    "reason": reason,
                    "has_ecdsa": pkg.ecdsa_sig is not None,
                    "has_mldsa": pkg.mldsa_sig is not None,
                    "fast_failed": fast_fail,
                    "mldsa_checked": pq_chk,
                }
            )
            return VerifyResult(
                accepted=accepted,
                reason=reason,
                ecdsa_checked=ec_chk,
                mldsa_checked=pq_chk,
                fast_failed=fast_fail,
                elapsed_us=dt_us,
            )

        # 0. Rate limit gate (protects HSM/MCU PQC verification queue)
        if self.policy.max_requests_per_window > 0 and self._rate_limited(ts):
            return finish(False, "RATE_LIMITED", fast_fail=True)

        # 1. Target ECU identity check
        if pkg.ecu_id != self.ecu_id:
            return finish(False, "ECU_ID_MISMATCH", fast_fail=True)

        # 2. Anti-rollback monotonic version & epoch check
        if self.policy.enforce_anti_rollback:
            if pkg.version <= self.current_version or pkg.security_epoch < self.current_epoch:
                return finish(False, "ROLLBACK_DETECTED", fast_fail=True)

        # 3. Firmware digest integrity check (cheap SHA-256)
        actual_fw_hash = hashlib.sha256(pkg.firmware).hexdigest()
        if actual_fw_hash != pkg.firmware_sha256:
            return finish(False, "FIRMWARE_HASH_MISMATCH", fast_fail=True)

        manifest = pkg.canonical_manifest_bytes()

        # 4. Presence checks (prevent classical-only downgrade)
        if pkg.ecdsa_sig is None:
            return finish(False, "MISSING_ECDSA_SIG", fast_fail=True)
        if self.policy.require_mldsa and pkg.mldsa_sig is None:
            return finish(False, "DOWNGRADE_MISSING_MLDSA", fast_fail=True)

        # 5. ECDSA P-256 pre-check (fast-fail before expensive ML-DSA verify)
        ec_ok = False
        try:
            self.ec_pub.verify(
                pkg.ecdsa_sig, DOMAIN_OTA_ECDSA + manifest, ec.ECDSA(hashes.SHA256())
            )
            ec_ok = True
        except InvalidSignature:
            ec_ok = False

        if self.policy.ecdsa_precheck_fast_fail and not ec_ok:
            return finish(False, "INVALID_ECDSA_FAST_FAIL", ec_chk=True, fast_fail=True)

        # 6. ML-DSA-65 verification
        pq_checked = False
        pq_ok = True
        if pkg.mldsa_sig is not None:
            pq_checked = True
            self.mldsa_invocations += 1
            if self.policy.require_composite_binding:
                pq_input = compute_composite_digest(manifest, pkg.ecdsa_sig)
            else:
                pq_input = hashlib.sha256(DOMAIN_OTA_MLDSA + manifest).digest()
            try:
                self.pq_pub.verify(pkg.mldsa_sig, pq_input)
                pq_ok = True
            except InvalidSignature:
                pq_ok = False

        if not ec_ok:
            return finish(False, "INVALID_ECDSA", ec_chk=True, pq_chk=pq_checked)
        if not pq_ok:
            return finish(
                False,
                "INVALID_MLDSA_OR_COMPOSITE_MISMATCH",
                ec_chk=True,
                pq_chk=pq_checked,
            )

        # 7. Accept and advance monotonic counters
        if pkg.version > self.current_version:
            self.current_version = pkg.version
        if pkg.security_epoch > self.current_epoch:
            self.current_epoch = pkg.security_epoch
        return finish(True, "ACCEPTED", ec_chk=True, pq_chk=pq_checked)
