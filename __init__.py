"""Hermes directory-plugin entry point for canoncheck."""

from __future__ import annotations

if __package__:
    from .canoncheck_plugin import register
else:
    from canoncheck_plugin import register

__all__ = ["register"]
