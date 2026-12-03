"""Controlled adversarial testing, fuzzing, and seed corpus management."""

from __future__ import annotations

from .corpus import Corpus, CorpusEntry, add_entry, load_corpus, save_corpus
from .harness import adversarial_limitations, run_adversarial_suite, run_fuzz

__all__ = [
    "Corpus",
    "CorpusEntry",
    "add_entry",
    "adversarial_limitations",
    "load_corpus",
    "run_adversarial_suite",
    "run_fuzz",
    "save_corpus",
]
