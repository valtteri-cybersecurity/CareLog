def upgrade(cursor):
    # An account can exist without a password. NULL means that no password
    # sign-in is possible for it. The application account has no privilege
    # on password_hash, so accounts it creates always start with NULL.
    # Existing values are not changed.
    cursor.execute("""
        ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL
    """)
