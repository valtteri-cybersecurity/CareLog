"""The lifecycle states of a key encryption key (SEC-11).

    state          create   runtime unwrap   rewrap source
    active         yes      yes              yes
    decrypt-only   no       yes              yes
    quarantined    no       no               only if separately authorized
    disabled       no       no               no
    destroyed      no       no               no

Only an active key can be the destination of a rewrap.

Quarantined is a state of the application and of its permission policy, for a
key that is suspected to be misused. It does not mean that the key is disabled
in AWS KMS. A key that is physically disabled there cannot be used by ReEncrypt
either, so a quarantined key must stay enabled in KMS, with runtime access
removed by policy, until it has been rewrapped away.

Automatic rotation of key material inside AWS KMS is not a state change. The
logical KMS key, its ARN and the registry epoch stay the same, KMS still reads
old wrapped keys and CareLog does nothing. It replaces no data key.
"""

KEY_STATE_ACTIVE = "active"
KEY_STATE_DECRYPT_ONLY = "decrypt-only"
KEY_STATE_QUARANTINED = "quarantined"
KEY_STATE_DISABLED = "disabled"
KEY_STATE_DESTROYED = "destroyed"
APPROVED_KEY_STATES = frozenset(
    {
        KEY_STATE_ACTIVE,
        KEY_STATE_DECRYPT_ONLY,
        KEY_STATE_QUARANTINED,
        KEY_STATE_DISABLED,
        KEY_STATE_DESTROYED,
    }
)

# The states in which the running application can unwrap data keys.
USABLE_KEY_STATES = frozenset({KEY_STATE_ACTIVE, KEY_STATE_DECRYPT_ONLY})


def is_rewrap_source_state(
    key_state: str, *, is_quarantine_authorized: bool
) -> bool:
    """Tell whether a key in this state can be the source of a rewrap."""
    if key_state in USABLE_KEY_STATES:
        return True
    if key_state == KEY_STATE_QUARANTINED:
        return is_quarantine_authorized is True
    return False
