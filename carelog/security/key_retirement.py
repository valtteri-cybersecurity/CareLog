"""The conditions of destroying a key and of handling an exposure (SEC-11).

Nothing here destroys, disables or schedules the deletion of any key. These are
checks that administration code must pass before it does so with a separately
authorized tool.

A key may only be destroyed when it is disabled and a complete inventory shows
that nothing refers to it any more: accepted records, history versions, old
wrappers, data exports and retained backups. An unknown or incomplete
inventory blocks destruction, because a destroyed key makes every value under
it unreadable for good.

Destroying a key is not a general way to erase personal data under the GDPR. A
key protects many values, and erasure follows the approved retention policy of
the data itself.
"""

from dataclasses import dataclass
from dataclasses import field

from carelog.security.key_lifecycle import KEY_STATE_DISABLED
from carelog.security.key_registry import KeyEntry
from carelog.security.key_registry import KeyRegistry
from carelog.security.key_registry import check_key_entry
from carelog.security.key_registry import check_key_registry

CATEGORY_ACCEPTED_RECORDS = "accepted-records"
CATEGORY_HISTORY_VERSIONS = "history-versions"
CATEGORY_OLD_WRAPPERS = "old-wrappers"
CATEGORY_DATA_EXPORTS = "data-exports"
CATEGORY_RETAINED_BACKUPS = "retained-backups"
# Every category must be reported, also when it has no references.
REFERENCE_CATEGORIES = (
    CATEGORY_ACCEPTED_RECORDS,
    CATEGORY_HISTORY_VERSIONS,
    CATEGORY_OLD_WRAPPERS,
    CATEGORY_DATA_EXPORTS,
    CATEGORY_RETAINED_BACKUPS,
)

BLOCKER_NOT_REGISTERED = "key-not-registered"
BLOCKER_NOT_DISABLED = "key-not-disabled"
BLOCKER_NO_INVENTORY = "inventory-missing"
BLOCKER_OTHER_KEY = "inventory-of-another-key"
BLOCKER_STALE_INVENTORY = "inventory-taken-before-disable"
BLOCKER_UNEXPECTED_CATEGORY = "category-unexpected"
BLOCKER_MISSING_CATEGORY = "category-missing"
BLOCKER_UNKNOWN_COUNT = "category-unknown"
BLOCKER_REFERENCES = "references-exist"

ACTION_KEK_REWRAP = "kek-rewrap"
ACTION_DEK_RESEAL = "dek-reseal"
ACTION_APPROVED_DELETION = "approved-deletion"
REMEDIATION_ACTIONS = frozenset(
    {ACTION_KEK_REWRAP, ACTION_DEK_RESEAL, ACTION_APPROVED_DELETION}
)

DESTRUCTION_BLOCKED_ERROR = "key destruction is blocked"
ACTION_VALUE_ERROR = "unsupported remediation action"
EXPOSURE_TYPE_ERROR = "is_dek_exposed must be bool"


class KeyDestructionBlockedError(Exception):
    """A key must not be destroyed now."""


@dataclass(frozen=True, kw_only=True)
class ReferenceCount:
    """How many references to a key one category holds.

    count is None when it is not known. is_complete is True only if every
    source of the category was searched.
    """

    category: str
    count: int | None
    is_complete: bool


@dataclass(frozen=True, kw_only=True)
class ReferenceInventory:
    """The references to exactly one key version of one environment.

    The names of a key can repeat between environments, so the environment and
    the backend reference of the key that was searched are required too.
    observed_key_state is the state of the key when the search started. Only a
    search of a disabled key counts, because new references could still appear
    before that.
    """

    environment: str
    backend_reference: str = field(repr=False)
    observed_key_state: str
    provider_id: str
    kek_id: str
    kek_version: int
    counts: tuple[ReferenceCount, ...]


def find_destruction_blockers(
    *,
    registry: KeyRegistry,
    entry: KeyEntry,
    inventory: ReferenceInventory | None,
) -> tuple[str, ...]:
    """Return every reason that blocks destruction. Empty means none."""
    check_key_registry(registry)
    check_key_entry(entry)
    blockers = []

    if not registry.contains_entry(entry):
        blockers.append(BLOCKER_NOT_REGISTERED)
    if entry.key_state != KEY_STATE_DISABLED:
        blockers.append(BLOCKER_NOT_DISABLED)

    if type(inventory) is not ReferenceInventory:
        blockers.append(BLOCKER_NO_INVENTORY)
    elif not _is_inventory_of(inventory, registry, entry):
        blockers.append(BLOCKER_OTHER_KEY)
    else:
        if inventory.observed_key_state != KEY_STATE_DISABLED:
            blockers.append(BLOCKER_STALE_INVENTORY)
        for blocker in _find_inventory_blockers(inventory.counts):
            blockers.append(blocker)

    return tuple(blockers)


def require_destruction_allowed(
    *,
    registry: KeyRegistry,
    entry: KeyEntry,
    inventory: ReferenceInventory | None,
) -> None:
    """Raise KeyDestructionBlockedError unless nothing blocks destruction."""
    blockers = find_destruction_blockers(
        registry=registry, entry=entry, inventory=inventory
    )
    if len(blockers) != 0:
        raise KeyDestructionBlockedError(DESTRUCTION_BLOCKED_ERROR)


def is_sufficient_remediation(action: str, *, is_dek_exposed: bool) -> bool:
    """Tell whether an action is an adequate answer to an exposure.

    A KEK rewrap is never enough when a data key may have been disclosed. A
    reseal or an approved deletion limits further use but cannot undo the
    disclosure that already happened.
    """
    if action not in REMEDIATION_ACTIONS:
        raise ValueError(ACTION_VALUE_ERROR)
    if type(is_dek_exposed) is not bool:
        raise TypeError(EXPOSURE_TYPE_ERROR)
    if action == ACTION_KEK_REWRAP:
        return not is_dek_exposed
    return True


def _is_inventory_of(
    inventory: ReferenceInventory, registry: KeyRegistry, entry: KeyEntry
) -> bool:
    """Tell whether an inventory describes exactly this key version."""
    if inventory.environment != registry.environment:
        return False
    if inventory.backend_reference != entry.backend_reference:
        return False
    if inventory.provider_id != entry.provider_id:
        return False
    if inventory.kek_id != entry.kek_id:
        return False
    if type(inventory.kek_version) is not int:
        return False
    return inventory.kek_version == entry.kek_version


def _find_inventory_blockers(counts: object) -> list[str]:
    """Return the reasons that the counts of an inventory block destruction."""
    if type(counts) is not tuple:
        return [BLOCKER_NO_INVENTORY]

    blockers = []
    seen_categories = []
    for item in counts:
        if type(item) is not ReferenceCount:
            blockers.append(BLOCKER_UNEXPECTED_CATEGORY)
            continue
        if item.category not in REFERENCE_CATEGORIES:
            blockers.append(BLOCKER_UNEXPECTED_CATEGORY)
            continue
        # Every reported line is checked, also a repeated category.
        seen_categories.append(item.category)
        if item.is_complete is not True:
            blockers.append(BLOCKER_UNKNOWN_COUNT)
        elif type(item.count) is not int or item.count < 0:
            blockers.append(BLOCKER_UNKNOWN_COUNT)
        elif item.count != 0:
            blockers.append(BLOCKER_REFERENCES)

    for category in REFERENCE_CATEGORIES:
        if category not in seen_categories:
            blockers.append(BLOCKER_MISSING_CATEGORY)

    return blockers
