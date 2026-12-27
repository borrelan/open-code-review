# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 alibaba/open-code-review Contributors

"""Image-only syntax leads: tree-sitter 0.25.2, python 0.25.0, dart 0.1.0.

No workspace imports, manifests, project execution or compiler claims. Python
resolution deliberately excludes namespace packages and absolute imports. Dart
resolution excludes package/conditional imports and shared part libraries.
"""

import posixpath
from collections import Counter
from collections.abc import Collection
from pathlib import Path
from typing import Iterator

from fact_sources import files_for, sources
from tree_sitter import Language, Node, Parser
import tree_sitter_dart
import tree_sitter_python

Lead = tuple[str, str, list[tuple[Path, int]]]
Module = tuple[Path, tuple[str, ...]]


def _nodes(root: Node) -> Iterator[Node]:
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.named_children))


def _package(path: Path, files: Collection[Path]) -> Module | None:
    directory = path.parent
    if directory / "__init__.py" not in files:
        return None
    while directory.parent != directory and directory.parent / "__init__.py" in files:
        directory = directory.parent
    parts = path.relative_to(directory).with_suffix("").parts
    return directory, parts[:-1] if parts[-1] == "__init__" else parts


def _python_targets(tree: Node, owner: Module, package_file: bool) -> Iterator[tuple[Module, int]]:
    for item in tree.named_children:
        if item.type != "import_from_statement":
            continue
        module = item.child_by_field_name("module_name")
        if module is None or module.type != "relative_import":
            continue
        prefix = next((n for n in module.named_children if n.type == "import_prefix"), None)
        name = next((n for n in module.named_children if n.type == "dotted_name"), None)
        # `from . import name` can bind an initializer attribute, not a module.
        if prefix is None or name is None:
            continue
        base = owner[1] if package_file else owner[1][:-1]
        levels = len(prefix.text)
        if levels > len(base) + 1:
            continue
        parent = base[:len(base) - levels + 1]
        yield (owner[0], parent + tuple(name.text.decode("utf-8").split("."))), item.start_point.row + 1


def _dart_targets(tree: Node, path: Path) -> Iterator[tuple[Path, int]]:
    for item in tree.named_children:
        if item.type != "import_or_export":
            continue
        imports = [node for node in _nodes(item) if node.type == "library_import"]
        uris = [node for node in _nodes(item) if node.type == "uri"]
        if len(imports) != 1 or len(uris) != 1:
            continue
        literal = uris[0].text.decode("utf-8")
        if len(literal) < 3 or literal[0] not in "\"'" or literal[-1] != literal[0]:
            continue
        uri = literal[1:-1]
        if any(char in uri for char in ("\\", "$", ":", "?", "#", "\n", "\r", "\"", "'")):
            continue
        target = Path(posixpath.normpath((path.parent / uri).as_posix()))
        if uri.startswith("/") or ".." in target.parts or target.suffix != ".dart":
            continue
        yield target, item.start_point.row + 1


def leads(root: Path, language: str, category: str) -> Iterator[Lead]:
    """Yield sorted, relative, 1-based source leads; primary location is first.

    Unused means a private top-level function's identifier occurs once in the
    exported regular Python package or standalone Dart file, never proven dead
    code. Methods, decorated functions and Dart part libraries are excluded.
    """
    if language not in ("python", "dart") or category not in ("architecture", "unused"):
        raise ValueError(f"Invalid selection for {root}: {language}/{category}")
    files = files_for(root, (".py" if language == "python" else ".dart",))
    grammar = tree_sitter_python if language == "python" else tree_sitter_dart
    parser = Parser(Language(grammar.language()))
    names = Counter()
    owners = {}
    modules = Counter()
    edges = {}
    candidates = []
    for path, source in sources(root, files):
        tree = parser.parse(source).root_node
        if tree.has_error:
            raise ValueError(f"Unsupported {language} syntax in {path}")
        owner = _package(path, files) if language == "python" else path
        if owner is None:
            continue
        owners[path] = owner
        modules[owner] += 1
        if language == "dart" and any(n.type in ("part_directive", "part_of_directive") for n in tree.named_children):
            continue
        scope = owner[0] if language == "python" else path
        for node in _nodes(tree):
            if node.type == "identifier":
                names[scope, node.text] += 1
        if category == "architecture":
            targets = _python_targets(tree, owner, path.name == "__init__.py") if language == "python" else _dart_targets(tree, path)
            for target, line in targets:
                if target != owner:
                    edges.setdefault((owner, target), (path, line))
        else:
            if language == "python" and any(n.type == "identifier" and n.text == b"__all__" for n in _nodes(tree)):
                continue
            for item in tree.named_children:
                if item.type != ("function_definition" if language == "python" else "function_signature"):
                    continue
                if language == "dart":
                    body = item.next_named_sibling
                    previous = item.prev_named_sibling
                    while previous and previous.type in ("comment", "documentation_comment"):
                        previous = previous.prev_named_sibling
                    if body is None or body.type != "function_body" or (previous and previous.type == "annotation"):
                        continue
                name = item.child_by_field_name("name")
                if name is not None and name.text.startswith(b"_") and not name.text.startswith(b"__") and name.text != b"_":
                    candidates.append((scope, name.text, path, name.start_point.row + 1))
    valid = {owner for owner, count in modules.items() if count == 1 and
             (language != "python" or all(modules[owner[0], owner[1][:i]] <= 1
                                          for i in range(len(owner[1]) + 1)))}
    results = []
    if category == "unused":
        for scope, name, path, line in candidates:
            if names[scope, name] == 1 and owners[path] in valid:
                scope_name = "regular Python package" if language == "python" else "standalone Dart file"
                results.append((language + "-private-single-identifier",
                                f"Private top-level function has one AST identifier occurrence in its exported {scope_name}; check dynamic, generated and external uses before removal.",
                                [(path, line)]))
    else:
        for (src, dst), here in edges.items():
            if src in valid and dst in valid and (dst, src) in edges and here < edges[dst, src]:
                results.append((language + "-reciprocal-import",
                                "Reciprocal explicit relative imports in exported source; verify runtime resolution and intended dependency direction.",
                                [here, edges[dst, src]]))
    yield from sorted(results, key=lambda result: (result[2], result[0]))
