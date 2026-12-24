"""Python client for the Sentinel AI gateway.

from sentinel_sdk import Sentinel

sentinel = Sentinel(api_key="sntl_...")
result = sentinel.inspect("Summarise this article for me")
if result.allowed:
    ...
"""

from .client import AsyncSentinel, Sentinel
from .errors import ActionBlocked, ApiError, ReviewRequired, SentinelError, SentinelUnavailable
from .models import Authorization, Document, InspectedSegment, Inspection, OutputCheck, Passage, Reason, Retrieval, Segment
from .session import AsyncSession, Session

__version__ = "0.1.0"
__all__ = [
    "ActionBlocked",
    "ApiError",
    "AsyncSentinel",
    "AsyncSession",
    "Authorization",
    "Document",
    "InspectedSegment",
    "Inspection",
    "OutputCheck",
    "Passage",
    "Reason",
    "Retrieval",
    "ReviewRequired",
    "Segment",
    "Sentinel",
    "SentinelError",
    "SentinelUnavailable",
    "Session",
]
