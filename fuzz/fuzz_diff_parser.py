"""Fuzzing harness for the unified diff parser."""

from __future__ import annotations

import sys

from patch_gate.parser import DiffParseError, parse_diff


def fuzz_one_input(data: bytes) -> None:
    """Exercise parse_diff against arbitrary byte inputs."""
    for strip in (1, 0):
        try:
            parse_diff(data, strip=strip)
        except DiffParseError:
            pass


def main() -> None:  # pragma: no cover
    import atheris

    atheris.Setup(sys.argv, fuzz_one_input)
    atheris.Fuzz()


if __name__ == "__main__":  # pragma: no cover
    main()
