"""Lexical Windows path policy for security-sensitive process launch inputs.

This module is platform-independent so its parsing rules can be regression-tested
on non-Windows hosts. It does not resolve reparse points, bind a path to a file
handle, or remove CreateProcess path-replacement races.
"""
from __future__ import annotations

import os
import unicodedata
from pathlib import PureWindowsPath


_RESERVED_DEVICE_NAMES = {
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
    *(f"COM{index}" for index in range(1, 10)),
    *(f"LPT{index}" for index in range(1, 10)),
    "COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³",
}
_INVALID_COMPONENT_CHARACTERS = frozenset('<>:"|?*')


def validate_windows_path_syntax(value: str | os.PathLike[str], *, purpose: str) -> str:
    """Validate an absolute local drive path and return its normalized spelling.

    Rejects UNC/device namespaces, ADS, traversal, Win32-invalid component
    characters, reserved DOS device names (including superscript aliases),
    Unicode control/format characters, and trailing dot/space aliases.
    """
    if type(purpose) is not str or purpose not in {"executable", "working_directory"}:
        raise ValueError("purpose must be executable or working_directory")
    try:
        raw = os.fspath(value)
    except TypeError:
        raise ValueError("path must be a string or path-like value") from None
    if type(raw) is not str or not raw:
        raise ValueError("path must be a non-empty text path")
    if any(unicodedata.category(character) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for character in raw):
        raise ValueError("path contains a control, format, or surrogate character")
    if raw.startswith(("\\\\", "//")):
        raise ValueError("UNC and device-namespace paths are not permitted")

    normalized = raw.replace("/", "\\")
    path = PureWindowsPath(normalized)
    if (
        not path.is_absolute()
        or len(path.drive) != 2
        or path.drive[1] != ":"
        or not ("A" <= path.drive[0] <= "Z" or "a" <= path.drive[0] <= "z")
        or not path.root
    ):
        raise ValueError("path must be an absolute drive-qualified local path")

    for component in path.parts[1:]:
        if component in {".", ".."}:
            raise ValueError("relative traversal components are not permitted")
        if component.endswith((" ", ".")):
            raise ValueError("trailing dots and spaces are not permitted")
        if any(character in _INVALID_COMPONENT_CHARACTERS for character in component):
            raise ValueError("path component contains a reserved Win32 character")
        device_base = component.split(".", 1)[0].rstrip(" .").upper()
        if device_base in _RESERVED_DEVICE_NAMES:
            raise ValueError("DOS device names are not permitted in paths")

    return str(path)



def reject_windows_reparse_points(
    value: str | os.PathLike[str], *, purpose: str
) -> None:
    """Reject existing reparse-point components in a validated local path.

    This checks each component with lstat so a symlink/junction/reparse point
    is not silently followed during this preflight. It is not handle-bound and
    cannot eliminate replacement races between this check and CreateProcess.
    """
    normalized = validate_windows_path_syntax(value, purpose=purpose)
    path = PureWindowsPath(normalized)
    current = PureWindowsPath(path.anchor)
    for component in path.parts[1:]:
        current = current / component
        metadata = os.lstat(str(current))
        attributes = int(getattr(metadata, "st_file_attributes", 0) or 0)
        if attributes & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
            raise ValueError("reparse-point path components are not permitted")
