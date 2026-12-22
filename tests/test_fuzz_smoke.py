"""Deterministic smoke tests for the diff parser fuzz harness."""

from __future__ import annotations

import importlib.util
import pathlib
import random

FUZZ_PATH = pathlib.Path(__file__).resolve().parent.parent / "fuzz" / "fuzz_diff_parser.py"
SPEC = importlib.util.spec_from_file_location("fuzz_diff_parser", FUZZ_PATH)
assert SPEC is not None and SPEC.loader is not None
fuzz_mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fuzz_mod)


def test_fuzz_diff_parser_corner_cases():
    corpus = [
        b"",
        b"\x00",
        b"GIT binary patch\nliteral 0\n",
        (
            b'diff --git "a/dir\\101.txt" "b/dir\\101.txt"\n'
            b'--- "a/dir\\101.txt"\n+++ "b/dir\\101.txt"\n'
        ),
        b"--- a/only_old.txt\n",
        b"diff --git a/x b/x\n@@ -1 +1 @@\n-a\n+b\n",
    ]
    for sample in corpus:
        fuzz_mod.fuzz_one_input(sample)


def test_fuzz_diff_parser_seeded_corpus():
    rng = random.Random(20261222)
    for _ in range(200):
        size = rng.randint(0, 256)
        payload = bytes(rng.randrange(256) for _ in range(size))
        fuzz_mod.fuzz_one_input(payload)
