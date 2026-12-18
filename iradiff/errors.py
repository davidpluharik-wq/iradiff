"""Errors raised by iradiff for unusable input."""

from __future__ import annotations


class IradiffError(Exception):
    """Base class for errors reported as ``iradiff: <message>``."""


class InputError(IradiffError):
    """A path could not be read, decoded or used."""
