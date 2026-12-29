from fastapi import HTTPException, status

__all__ = [
    "CREDENTIALS_EXCEPTION",
    "FORBIDDEN_EXCEPTION",
    "OAUTH_ERROR_EXCEPTION",
    "USER_EXISTS_EXCEPTION",
    "AccountLockedError",
    "AuthenticationError",
    "AuthorizationError",
    "FullAuthError",
    "InvalidPasswordError",
    "NoValidFieldsError",
    "OAuthAccountAlreadyLinkedError",
    "OAuthError",
    "OAuthProviderAlreadyLinkedError",
    "OAuthProviderError",
    "RefreshTokenReuseError",
    "TokenBlacklistedError",
    "TokenError",
    "TokenExpiredError",
    "UnknownFieldsError",
    "UserAlreadyExistsError",
    "UserNotFoundError",
    "credentials_error",
    "forbidden_error",
    "oauth_error",
    "user_exists_error",
]


class FullAuthError(Exception):
    """Base class for every exception this library raises."""


class AuthenticationError(FullAuthError):
    """Credentials are wrong, the user is unknown, or the account is inactive."""


class AuthorizationError(FullAuthError):
    """The authenticated user lacks the required role or permission."""


class TokenError(FullAuthError):
    """A token failed validation (bad signature, wrong type or purpose)."""


class UserAlreadyExistsError(FullAuthError):
    """Registration hit an existing account for the same login field."""


class UserNotFoundError(FullAuthError):
    """No user matches the given id or lookup field."""


class InvalidPasswordError(FullAuthError):
    """The password fails the configured validation rules or algorithm limits."""


class AccountLockedError(FullAuthError):
    """Login blocked because the lockout threshold was reached."""


class TokenBlacklistedError(TokenError):
    """The token was revoked (logout or explicit blacklisting)."""


class TokenExpiredError(TokenError):
    """The token's ``exp`` claim is in the past."""


class RefreshTokenReuseError(TokenError):
    """An already-rotated refresh token was presented; its family is revoked."""


class OAuthError(FullAuthError):
    """Base class for OAuth flow failures."""


class OAuthProviderError(OAuthError):
    """The identity provider rejected a request or answered unusably."""


class OAuthAccountAlreadyLinkedError(OAuthError):
    """The provider identity is already linked to a different user."""


class OAuthProviderAlreadyLinkedError(OAuthError):
    """The user already linked a different account from the same provider."""


class NoValidFieldsError(FullAuthError):
    """A profile update contained no updatable fields."""


class UnknownFieldsError(FullAuthError):
    """A profile update named fields that don't exist on the user schema."""

    def __init__(self, fields: set[str]) -> None:
        self.fields = fields
        super().__init__(f"Unknown fields: {', '.join(sorted(fields))}")


# A new instance per raise, never a shared one: raising extends the exception's
# traceback, so a module-level instance would keep the frames of every request it
# ever rejected, and the tokens in them, for the life of the process.


def credentials_error() -> HTTPException:
    """401 for missing, invalid or revoked credentials."""
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )


def forbidden_error() -> HTTPException:
    """403 for an authenticated user who lacks the required access."""
    return HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Not enough permissions",
    )


def user_exists_error() -> HTTPException:
    """409 for a registration that hits an existing account."""
    return HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail="A user with this email already exists",
    )


def oauth_error() -> HTTPException:
    """400 for any OAuth sign-in failure, without saying which."""
    return HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="OAuth authentication failed",
    )


# Kept for code that imports or compares against them. Do not raise these; call
# the matching function above.
CREDENTIALS_EXCEPTION = credentials_error()
FORBIDDEN_EXCEPTION = forbidden_error()
USER_EXISTS_EXCEPTION = user_exists_error()
OAUTH_ERROR_EXCEPTION = oauth_error()
