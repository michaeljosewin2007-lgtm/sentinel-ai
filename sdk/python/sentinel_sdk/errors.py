from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .models import Authorization


class SentinelError(Exception):
    """Base class of everything this package raises."""


class SentinelUnavailable(SentinelError):
    """The gateway could not be reached or failed. Nothing was decided, so treat the request as not allowed."""


class ApiError(SentinelError):
    """The gateway refused the request, for example because of a wrong key or invalid input."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(f"{message} ({code}, HTTP {status})")
        self.status, self.code, self.message = status, code, message


class ActionBlocked(SentinelError):
    """A guarded tool was not run."""

    def __init__(self, authorization: Authorization) -> None:
        super().__init__(f"Blocked: {authorization.recommended_action}")
        self.authorization = authorization


class ReviewRequired(ActionBlocked):
    """A person has to approve this exact call first. Repeat it with ``approval_id`` after that."""

    @property
    def approval_id(self) -> str | None:
        return self.authorization.approval_id
