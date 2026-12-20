"""Small, in-memory lexical search over the active ATT&CK catalog."""

import math
import re
from collections import Counter
from itertools import zip_longest

from .catalog import Technique

# Alerts tend to describe actions while ATT&CK names are often nouns.
_ALIASES = {
    "enumerate": "discovery",
    "enumerated": "discovery",
    "enumeration": "discovery",
    "listing": "discovery",
    "discover": "discovery",
    "discovered": "discovery",
    "created": "create",
    "creation": "create",
    "creating": "create",
    "executed": "execution",
    "execute": "execution",
    "scripting": "script",
}


def _terms(text: str) -> set[str]:
    terms = set()
    for w in re.findall(r"t[0-9]{4}(?:\.[0-9]{3})?|[a-z0-9]{3,}", text.casefold()):
        if w.endswith("sses"):
            w = w[:-2]
        elif len(w) > 4 and w.endswith("s") and not w.endswith("ss"):
            w = w[:-1]
        terms.add(_ALIASES.get(w, w))
    return terms


class TechniqueSearch:
    def __init__(self, catalog: dict[str, Technique]):
        self.names = {tid: _terms(t.name) for tid, t in catalog.items()}
        self.titles = {}
        self.documents = {}
        counts = Counter()
        for tid, item in catalog.items():
            title = self.names[tid] | self.names.get(item.parent_id, set())
            document = title | _terms(item.description)
            self.titles[tid] = title
            self.documents[tid] = document
            counts.update(document)
        self.weights = {word: math.log(1 + len(catalog) / n) for word, n in counts.items()}

    def _rank(self, query: str, limit: int) -> list[str]:
        terms = _terms(query)
        scores = {}
        for tid, document in self.documents.items():
            if tid.lower() in terms:
                scores[tid] = float("inf")
            elif hits := terms & document:
                # Prefer specific names, then their parent context, then mentions in prose.
                name = self.names[tid]
                score = sum(
                    self.weights[w] * (6 if w in name else 3 if w in self.titles[tid] else 1)
                    for w in sorted(hits)
                )
                if name and name <= terms:
                    score *= 2
                scores[tid] = score
        return sorted(scores, key=lambda tid: (-scores[tid], tid))[:limit]

    def search(self, queries: list[str], limit: int = 16) -> list[str]:
        # Interleave separate behaviors so one common phrase cannot fill the whole shortlist.
        ranked = [self._rank(query, limit) for query in queries]
        merged = (tid for row in zip_longest(*ranked) for tid in row if tid)
        return list(dict.fromkeys(merged))[:limit]
