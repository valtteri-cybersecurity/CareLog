import os


# Variables that a test run must not inherit. The production checks refuse
# a process that has any of them, so a test of the production configuration
# needs an environment without them. These values are written out here
# on purpose: they must not change when the production rules change.
AMBIENT_PREFIXES = ("CARELOG_", "AWS_", "PG", "GITHUB_")
AMBIENT_NAMES = ("DATABASE_URL",)
AMBIENT_NAME_WORDS = ("MIGRAT", "MAINTENANCE", "ADMIN", "OWNER")


def is_ambient_name(name):
    # GitHub Actions sets GITHUB_REPOSITORY_OWNER and
    # GITHUB_REPOSITORY_OWNER_ID. The word OWNER in a name is enough for
    # the production check to refuse the process.
    upper_name = name.upper()

    if upper_name.startswith(AMBIENT_PREFIXES):
        return True

    if upper_name in AMBIENT_NAMES:
        return True

    for word in AMBIENT_NAME_WORDS:
        if word in upper_name:
            return True

    return False


def clean_ambient_environment(monkeypatch):
    # Removes the ambient variables with monkeypatch, so that every value
    # returns when the test ends. Only names are used here, never values.
    names = list(os.environ.keys())

    for name in names:
        if is_ambient_name(name):
            monkeypatch.delenv(name, raising=False)
