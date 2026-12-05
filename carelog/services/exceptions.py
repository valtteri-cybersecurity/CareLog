# Service layer exceptions.
#
# These exceptions describe business and authorization failures without
# any knowledge of HTTP or FastAPI. The API layer converts them into
# HTTP responses in its exception handlers.
#
# Each exception inherits a built-in exception, so existing code and
# tests that catch ValueError or PermissionError keep working.


# Raised when a user ID does not match any user in the users table.
class UserNotFoundError(ValueError):
    pass


# Raised when the user exists but has been deactivated (is_active is false).
class InactiveUserError(PermissionError):
    pass


# Raised when the user's role is not one of the allowed roles (ALLOWED_ROLES).
class InvalidUserRoleError(PermissionError):
    pass

# Raised when an operation requires administrator privileges.
class AdminRequiredError(PermissionError):
    pass

#Raised when user input fails validation.
class InputValidationError(ValueError):
    pass


# Raised when a record refers to a client that does not exist.
class ClientNotFoundError(ValueError):
    pass


# Raised when a record refers to a visit that does not exist, or to another
# worker's visit.
class VisitNotFoundError(ValueError):
    pass


# Raised when a record refers to a service that does not exist.
class ServiceNotFoundError(ValueError):
    pass


# Raised when the user chosen as the new worker of a record does not exist
# or may not work. This is a problem of the input, not of the caller, so
# it is an InputValidationError. It is also a PermissionError, so existing
# code that catches that keeps working.
class InvalidTargetUserError(InputValidationError, PermissionError):
    pass


# Raised when another account already uses the email address. Letter case
# does not matter. The message never contains the address.
class DuplicateEmailError(InputValidationError):
    pass


# Raised when a change would leave no active admin.
class LastActiveAdminError(InputValidationError):
    pass


# Raised when an admin tries to deactivate their own account.
class SelfDeactivationError(InputValidationError):
    pass
