# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 alibaba/open-code-review Contributors

"""Bounded syntax leads; never import project modules or interpret configuration."""

import posixpath
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

import tree_sitter_javascript
import tree_sitter_typescript
from fact_sources import files_for, sources
from tree_sitter import Language, Parser


EXTENSIONS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
LANGUAGES = {
    "javascript": Language(tree_sitter_javascript.language()),
    "typescript": Language(tree_sitter_typescript.language_typescript()),
    "tsx": Language(tree_sitter_typescript.language_tsx()),
}
Lead = tuple[str, str, list[tuple[Path, int]]]


def nodes(root):
    pending = [root]
    while pending:
        node = pending.pop()
        yield node
        if node.type not in ("comment", "string"):
            pending.extend(reversed(node.named_children))


def resolve_import(source: Path, specifier: str, files: set[Path]) -> Path | None:
    if not specifier.startswith(("./", "../")) or any(c in specifier for c in "\\?#"):
        return None
    target = Path(posixpath.normpath((source.parent / specifier).as_posix()))
    if target.is_absolute() or ".." in target.parts:
        return None
    if target.suffix in EXTENSIONS:
        candidates = [target]
        for extension in {".js": (".ts", ".tsx"), ".jsx": (".tsx",),
                          ".mjs": (".mts",), ".cjs": (".cts",)}.get(target.suffix, ()):
            candidates.append(target.with_suffix(extension))
    elif not target.suffix:
        candidates = [Path(str(target) + ext) for ext in EXTENSIONS]
        candidates.extend(target / ("index" + ext) for ext in EXTENSIONS)
    else:
        return None
    matches = set(candidates) & files
    if len(matches) != 1:
        return None
    found = matches.pop()
    return found if found != source else None


def leads(root: Path, language: str, category: str) -> Iterator[Lead]:
    if language != "web" or category not in ("architecture", "unused"):
        raise ValueError("expected web language and architecture or unused category")
    known_files = files_for(root, EXTENSIONS)
    parsers = {name: Parser(grammar) for name, grammar in LANGUAGES.items()}
    edges = {}
    candidates = []
    for path, source in sources(root, known_files):
        grammar = "tsx" if path.suffix == ".tsx" else (
            "typescript" if path.suffix in (".ts", ".mts", ".cts") else "javascript")
        tree = parsers[grammar].parse(source).root_node
        if tree.has_error:
            raise ValueError(f"unsupported web syntax in {path}")
        if category == "architecture":
            for item in tree.named_children:
                if item.type not in ("import_statement", "export_statement"):
                    continue
                specifier = item.child_by_field_name("source")
                if specifier is None or any(c.type == "escape_sequence" for c in specifier.named_children):
                    continue
                target = resolve_import(path, specifier.text[1:-1].decode("utf-8"), known_files)
                if target is not None:
                    edges.setdefault((path, target), item.start_point.row + 1)
            continue
        module = path.suffix in (".mjs", ".cjs", ".mts", ".cts") or any(
            item.type in ("import_statement", "export_statement") for item in tree.named_children)
        if not module:
            continue
        names = Counter()
        unsafe_lookup = False
        for node in nodes(tree):
            if "identifier" in node.type:
                names[node.text] += 1
                unsafe_lookup |= b"\\" in node.text or node.text == b"eval"
            unsafe_lookup |= node.type == "with_statement"
        if unsafe_lookup:
            continue
        for item in tree.named_children:
            if item.type not in ("function_declaration", "generator_function_declaration"):
                continue
            name = item.child_by_field_name("name")
            if name is not None and names[name.text] == 1:
                candidates.append((path, item.start_point.row + 1, name.text.decode("utf-8")))
    for path, line, name in sorted(candidates):
        yield ("web-private-single-identifier",
               f"Non-exported module function {name!r} has one identifier occurrence in this file. Check dynamic and generated references before removal.",
               [(path, line)])
    for (source, target), line in sorted(edges.items()):
        if source < target and (target, source) in edges:
            yield ("web-reciprocal-import",
                   "Resolved relative imports are reciprocal in the exported web source. Verify intended dependency ownership; this is not an architectural violation.",
                   [(source, line), (target, edges[target, source])])
