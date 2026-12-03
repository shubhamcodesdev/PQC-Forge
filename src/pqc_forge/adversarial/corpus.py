"""Seed corpus management for adversarial testing.

Corpus entries contain only public or synthetic bytes. Private keys and shared
secrets are never written to a corpus.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..errors import ValidationError as ForgeValidationError


class CorpusEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    algorithm: str
    parameter_set: str
    operation: str
    input_class: str
    data_hex: str
    sha256: str

    @classmethod
    def create(
        cls,
        *,
        id: str,
        algorithm: str,
        parameter_set: str,
        operation: str,
        input_class: str,
        data: bytes,
    ) -> CorpusEntry:
        return cls(
            id=id,
            algorithm=algorithm,
            parameter_set=parameter_set,
            operation=operation,
            input_class=input_class,
            data_hex=data.hex(),
            sha256=hashlib.sha256(data).hexdigest(),
        )

    def data(self) -> bytes:
        return bytes.fromhex(self.data_hex)


class Corpus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    name: str
    entries: list[CorpusEntry] = Field(default_factory=list)


def load_corpus(path: Path) -> Corpus:
    if not path.exists():
        return Corpus(name=path.stem)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        corpus = Corpus.model_validate(raw)
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        raise ForgeValidationError(f"cannot load corpus {path}: {exc}") from exc
    for entry in corpus.entries:
        actual = hashlib.sha256(entry.data()).hexdigest()
        if actual != entry.sha256:
            raise ForgeValidationError(
                f"corpus entry {entry.id!r} failed its SHA-256 integrity check"
            )
    return corpus


def save_corpus(corpus: Corpus, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(corpus.model_dump(mode="json"), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def add_entry(corpus: Corpus, entry: CorpusEntry) -> None:
    """Add or replace an entry by id."""
    corpus.entries = [existing for existing in corpus.entries if existing.id != entry.id]
    corpus.entries.append(entry)
    corpus.entries.sort(key=lambda item: item.id)
