"""Typed API errors mapped to the SRS error envelope."""
from __future__ import annotations


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, details: dict | list | None = None,
                 headers: dict[str, str] | None = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.details = details
        self.headers = headers or {}


def bad_request(code: str, message: str, details=None) -> ApiError:
    return ApiError(400, code, message, details)


def unauthorized(message: str = "Authentication required", code: str = "unauthorized") -> ApiError:
    return ApiError(401, code, message)


def forbidden(message: str = "Not allowed", code: str = "forbidden") -> ApiError:
    return ApiError(403, code, message)


def not_found(message: str = "Resource not found") -> ApiError:
    # Same response whether the resource is absent or belongs to another tenant.
    return ApiError(404, "not_found", message)


def conflict(code: str, message: str, details=None) -> ApiError:
    return ApiError(409, code, message, details)


def unprocessable(code: str, message: str, details=None) -> ApiError:
    return ApiError(422, code, message, details)


def too_many(retry_after: int, message: str = "Rate or quota limit reached", code: str = "rate_limited") -> ApiError:
    return ApiError(429, code, message, {"retry_after": retry_after}, {"Retry-After": str(max(1, int(retry_after)))})


def unavailable(message: str = "Dependency unavailable", code: str = "unavailable") -> ApiError:
    return ApiError(503, code, message)
