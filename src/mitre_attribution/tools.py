"""Read-only ATT&CK operations shared by the attribution agent and Python callers."""

from typing import TypedDict

from .catalog import Technique
from .search import TechniqueSearch


class Candidate(TypedDict):
    """A JSON-ready catalog excerpt, qualified by parent name where applicable."""

    id: str
    name: str
    definition: str


class TechniqueTools:
    def __init__(self, catalog: dict[str, Technique]):
        self.catalog = catalog
        self.index = TechniqueSearch(catalog)
        self._children: dict[str, list[str]] = {}
        for item in catalog.values():
            if item.parent_id:
                self._children.setdefault(item.parent_id, []).append(item.id)

    def lookup(self, technique_id: str) -> Technique:
        """Return the full canonical record. Unknown or inactive IDs raise KeyError."""
        return self.catalog[technique_id.strip().upper()]

    def _candidate(self, tid: str, length: int) -> Candidate:
        item = self.lookup(tid)
        parent = self.catalog.get(item.parent_id)
        name = f"{parent.name} / {item.name}" if parent else item.name
        return {"id": item.id, "name": name, "definition": item.description[:length]}

    def search(self, keywords: str | list[str], *, limit: int = 16) -> list[Candidate]:
        """Rank one or more phrases and return short excerpts for selection."""
        if limit < 0:
            raise ValueError("Search limit must be nonnegative.")
        queries = [keywords] if isinstance(keywords, str) else keywords
        return [self._candidate(tid, 240) for tid in self.index.search(queries, limit)]

    def expand(self, technique_ids: str | list[str]) -> list[Candidate]:
        """Return selected IDs first, then their direct parents or children for review."""
        ids = [technique_ids] if isinstance(technique_ids, str) else technique_ids
        selected = [self.lookup(tid) for tid in ids]
        ordered = dict.fromkeys(item.id for item in selected)
        for item in selected:
            if item.parent_id in self.catalog:
                ordered[item.parent_id] = None
            else:
                ordered.update(dict.fromkeys(self._children.get(item.id, [])))
        return [self._candidate(tid, 800) for tid in ordered]
