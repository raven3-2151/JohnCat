"""John converter integrations used by JohnCat."""

from .registry import (
    OFFICE_SUFFIXES,
    converter_for_path,
    converters_summary,
    office2john_script_path,
    supported_suffixes,
)

__all__ = [
    "OFFICE_SUFFIXES",
    "converter_for_path",
    "converters_summary",
    "office2john_script_path",
    "supported_suffixes",
]
