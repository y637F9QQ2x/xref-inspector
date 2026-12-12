"""Exceptions raised on purpose by :mod:`xref_inspector.core`."""

from __future__ import annotations

__all__ = ("LimitExceeded", "NewerVersionError", "ParseError", "XrefInspectorError")


class XrefInspectorError(Exception):
    """Base class of every exception the core raises on purpose."""


class ParseError(XrefInspectorError, ValueError):
    """Input is malformed: an export file, a stored record or text typed by the user."""


class LimitExceeded(ParseError):
    """Input is larger than a hard limit (size, item count or nesting depth)."""


class NewerVersionError(ParseError):
    """A stored record was written by a newer Xref Inspector."""
