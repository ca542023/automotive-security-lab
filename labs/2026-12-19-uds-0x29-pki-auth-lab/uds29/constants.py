"""Constants for the ISO 14229-1 Service 0x29 Authentication lab.

Values follow ISO 14229-1:2020 (retained in ISO 14229-1:2026, 4th edition).
The lab only implements the APCE (Authentication with PKI Certificate
Exchange) mode, matching what AUTOSAR Classic DCM supports out of the box.
"""

from enum import Enum, IntEnum


class SID(IntEnum):
    """UDS service identifiers used in this lab."""

    DIAGNOSTIC_SESSION_CONTROL = 0x10
    READ_DATA_BY_IDENTIFIER = 0x22
    SECURITY_ACCESS = 0x27
    AUTHENTICATION = 0x29
    WRITE_DATA_BY_IDENTIFIER = 0x2E
    ROUTINE_CONTROL = 0x31
    REQUEST_DOWNLOAD = 0x34
    TRANSFER_DATA = 0x36
    REQUEST_TRANSFER_EXIT = 0x37
    TESTER_PRESENT = 0x3E


POSITIVE_RESPONSE_OFFSET = 0x40
NEGATIVE_RESPONSE_SID = 0x7F


class Session(IntEnum):
    DEFAULT = 0x01
    PROGRAMMING = 0x02
    EXTENDED = 0x03


class ResetType(IntEnum):
    HARD = 0x01
    KEY_OFF_ON = 0x02
    SOFT = 0x03


class AuthTask(IntEnum):
    """Sub-functions (authenticationTask) of service 0x29."""

    DEAUTHENTICATE = 0x00
    VERIFY_CERTIFICATE_UNIDIRECTIONAL = 0x01
    VERIFY_CERTIFICATE_BIDIRECTIONAL = 0x02
    PROOF_OF_OWNERSHIP = 0x03
    TRANSMIT_CERTIFICATE = 0x04
    REQUEST_CHALLENGE_FOR_AUTHENTICATION = 0x05
    VERIFY_PROOF_OF_OWNERSHIP_UNIDIRECTIONAL = 0x06
    VERIFY_PROOF_OF_OWNERSHIP_BIDIRECTIONAL = 0x07
    AUTHENTICATION_CONFIGURATION = 0x08


class AuthReturn(IntEnum):
    """authenticationReturnParameter (ISO 14229-1:2020, Annex B.5)."""

    REQUEST_ACCEPTED = 0x00
    GENERAL_REJECT = 0x01
    AUTHENTICATION_CONFIGURATION_APCE = 0x02
    AUTHENTICATION_CONFIGURATION_ACR_ASYMMETRIC = 0x03
    AUTHENTICATION_CONFIGURATION_ACR_SYMMETRIC = 0x04
    DEAUTHENTICATION_SUCCESSFUL = 0x10
    CERTIFICATE_VERIFIED_OWNERSHIP_VERIFICATION_NECESSARY = 0x11
    OWNERSHIP_VERIFIED_AUTHENTICATION_COMPLETE = 0x12
    CERTIFICATE_VERIFIED = 0x13


class NRC(IntEnum):
    """Negative response codes used in this lab (ISO 14229-1)."""

    SERVICE_NOT_SUPPORTED = 0x11
    SUB_FUNCTION_NOT_SUPPORTED = 0x12
    INCORRECT_MESSAGE_LENGTH_OR_INVALID_FORMAT = 0x13
    CONDITIONS_NOT_CORRECT = 0x22
    REQUEST_SEQUENCE_ERROR = 0x24
    REQUEST_OUT_OF_RANGE = 0x31
    SECURITY_ACCESS_DENIED = 0x33
    INVALID_KEY = 0x35
    EXCEED_NUMBER_OF_ATTEMPTS = 0x36
    REQUIRED_TIME_DELAY_NOT_EXPIRED = 0x37

    # 0x50-0x5D: service 0x29 specific NRCs
    CERTIFICATE_VERIFICATION_FAILED_INVALID_TIME_PERIOD = 0x50
    CERTIFICATE_VERIFICATION_FAILED_INVALID_SIGNATURE = 0x51
    CERTIFICATE_VERIFICATION_FAILED_INVALID_CHAIN_OF_TRUST = 0x52
    CERTIFICATE_VERIFICATION_FAILED_INVALID_TYPE = 0x53
    CERTIFICATE_VERIFICATION_FAILED_INVALID_FORMAT = 0x54
    CERTIFICATE_VERIFICATION_FAILED_INVALID_CONTENT = 0x55
    CERTIFICATE_VERIFICATION_FAILED_INVALID_SCOPE = 0x56
    CERTIFICATE_VERIFICATION_FAILED_INVALID_CERTIFICATE = 0x57
    OWNERSHIP_VERIFICATION_FAILED = 0x58
    CHALLENGE_CALCULATION_FAILED = 0x59
    SETTING_ACCESS_RIGHTS_FAILED = 0x5A
    SESSION_KEY_CREATION_DERIVATION_FAILED = 0x5B
    CONFIGURATION_DATA_USAGE_FAILED = 0x5C
    DEAUTHENTICATION_FAILED = 0x5D

    SERVICE_NOT_SUPPORTED_IN_ACTIVE_SESSION = 0x7F


class Role(str, Enum):
    """Diagnostic role carried by an OEM-issued tester certificate."""

    UNAUTHENTICATED = "UNAUTHENTICATED"
    DEALER_TECH = "DEALER_TECH"
    SUPPLIER_TEST = "SUPPLIER_TEST"
    OEM_ENGINEER = "OEM_ENGINEER"


# Higher value = broader diagnostic rights. The ordering is a lab policy;
# real OEMs map roles to individual services/DIDs in the DCM configuration.
ROLE_LEVEL = {
    Role.UNAUTHENTICATED: 0,
    Role.DEALER_TECH: 10,
    Role.SUPPLIER_TEST: 20,
    Role.OEM_ENGINEER: 30,
}

# Minimum role needed for each lab operation.
ACCESS_MIN_LEVEL = {
    "read_did": Role.UNAUTHENTICATED,
    "extended_session": Role.UNAUTHENTICATED,
    "tester_present": Role.UNAUTHENTICATED,
    "programming_session": Role.DEALER_TECH,
    "routine_control": Role.DEALER_TECH,
    "write_did": Role.SUPPLIER_TEST,
    "request_download": Role.OEM_ENGINEER,
}

# Lab-private OIDs (enterprise number 55555 is a documentation placeholder).
ROLE_EXTENSION_OID = "1.3.6.1.4.1.55555.1.1"  # UTF8String role name
UDS29_AUTH_EKU_OID = "1.3.6.1.4.1.55555.2.1"  # id-kp-uds29Auth (diagnostic tester)
UDS29_ECU_EKU_OID = "1.3.6.1.4.1.55555.2.2"   # id-kp-uds29EcuAuth (ECU identity, bidirectional APCE)

# Domain-separation prefix for the proof-of-ownership signature.
# ISO 14229-1 leaves the PoO algorithm OEM-specific; this lab signs
#   POWN_CONTEXT || serverChallenge (length-prefixed) || clientChallenge (length-prefixed)
# with ECDSA P-256 / SHA-256. Both directions use the same message so the
# signature binds both nonces.
POWN_CONTEXT = b"UDS29-APCE-POWN-v1"

CHALLENGE_LENGTH = 16
MIN_CLIENT_CHALLENGE_LENGTH = 8
