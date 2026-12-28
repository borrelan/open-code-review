# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 alibaba/open-code-review Contributors

"""Source-only syntax leads; the image owns the parser and output adapter."""

from collections import Counter
from collections.abc import Iterator
from pathlib import Path

import tree_sitter_go
import tree_sitter_java
from fact_sources import files_for, sources
from tree_sitter import Language, Parser

Lead = tuple[str, str, list[tuple[Path, int]]]


def walk(node):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.named_children))


def text(node):
    return node.text.decode("utf-8")


def pairs(edges, counts, rule, message):
    for (source, target), here in sorted(edges.items()):
        if source < target and counts[source] == counts[target] == 1 and (target, source) in edges:
            yield rule, message, [here, edges[target, source]]


def go_leads(records, category):
    names, definitions = Counter(), Counter()
    candidates, structs = [], []
    for path, tree in records:
        package = next((n for n in tree.named_children if n.type == "package_clause"), None)
        if package is None:
            raise ValueError(f"Missing Go package in {path}")
        scope = (path.parent.as_posix(), text(package.named_children[0]))
        names.update((scope, text(n)) for n in walk(tree) if n.type.endswith("identifier"))
        directives = any(n.type == "comment" and n.text.startswith(b"//go:") for n in tree.named_children)
        for item in tree.named_children:
            name = item.child_by_field_name("name")
            if item.type == "function_declaration" and name is not None and not directives:
                spelling = text(name)
                if spelling[0].islower() and spelling not in ("main", "init") and item.child_by_field_name("body"):
                    candidates.append((scope, spelling, path, name.start_point.row + 1))
            if item.type == "type_declaration":
                for spec in item.named_children:
                    name, body = spec.child_by_field_name("name"), spec.child_by_field_name("type")
                    if name is None:
                        continue
                    owner = (*scope, text(name))
                    definitions[owner] += 1
                    if category == "architecture" and body and body.type == "struct_type" and spec.child_by_field_name("type_parameters") is None:
                        for field in walk(body):
                            if field.type != "field_declaration":
                                continue
                            field_type = field.child_by_field_name("type")
                            if field_type:
                                for ref in walk(field_type):
                                    if ref.type == "type_identifier" and ref.parent.type != "qualified_type":
                                        structs.append((owner, path, text(ref), ref.start_point.row + 1))
    if category == "unused":
        for scope, name, path, line in candidates:
            if names[scope, name] == 1:
                yield ("go-private-single-identifier",
                       "Unexported package function identifier occurs once in this source package. Check generated, reflective and external references before removal.",
                       [(path, line)])
        return
    edges = {}
    for owner, path, name, line in structs:
        target = (*owner[:-1], name)
        if target != owner and definitions[target] == 1:
            edges.setdefault((owner, target), (path, line))
    yield from pairs(edges, definitions, "go-reciprocal-type-reference",
                     "Uniquely declared package-local struct types refer to each other in field types. Review intended ownership; this does not resolve module imports or establish a violation.")


JAVA_TYPES = {"class_declaration", "interface_declaration", "enum_declaration", "record_declaration", "annotation_type_declaration"}


def modifiers(node):
    return next((n for n in node.named_children if n.type == "modifiers"), None)


def java_leads(records, category):
    definitions, owners, imports = Counter(), {}, {}
    for path, tree in records:
        if category == "unused":
            names = Counter(text(n) for n in walk(tree) if n.type == "identifier")
            for node in walk(tree):
                if node.type != "method_declaration" or node.child_by_field_name("body") is None:
                    continue
                flags, name = modifiers(node), node.child_by_field_name("name")
                if flags is None or name is None or not any(c.type == "private" for c in flags.children):
                    continue
                if any(c.type.endswith("annotation") for c in flags.named_children):
                    continue
                if names[text(name)] == 1:
                    yield ("java-private-single-identifier",
                           "Explicitly private, unannotated method identifier occurs once in this source file. Check reflective and generated references before removal.",
                           [(path, name.start_point.row + 1)])
            continue
        package = next((n for n in tree.named_children if n.type == "package_declaration"), None)
        if package is None:
            continue
        package_name = text(package.named_children[-1])
        parts = tuple(package_name.split("."))
        if path.parent.parts[-len(parts):] != parts:
            continue
        scope = Path(*path.parent.parts[:-len(parts)]).as_posix()
        declarations = [n for n in tree.named_children if n.type in JAVA_TYPES]
        for declaration in declarations:
            name = text(declaration.child_by_field_name("name"))
            definitions[scope, package_name + "." + name] += 1
        if len(declarations) != 1:
            continue
        declaration = declarations[0]
        name = text(declaration.child_by_field_name("name"))
        flags = modifiers(declaration)
        if name != path.stem or flags is None or not any(c.type == "public" for c in flags.children):
            continue
        owner = (scope, package_name + "." + name)
        owners[owner] = path
        imports[owner] = []
        for node in tree.named_children:
            if node.type != "import_declaration" or any(c.type in ("static", "asterisk") for c in node.children):
                continue
            target = next((n for n in node.named_children if n.type == "scoped_identifier"), None)
            if target:
                imports[owner].append(((scope, text(target)), (path, node.start_point.row + 1)))
    edges = {}
    for owner, selected in imports.items():
        simple_names = Counter(target[1].rsplit(".", 1)[-1] for target, _ in selected)
        for target, location in selected:
            if (target != owner and target in owners and definitions[target] == 1
                    and simple_names[target[1].rsplit(".", 1)[-1]] == 1):
                edges.setdefault((owner, target), location)
    yield from pairs(edges, definitions, "java-reciprocal-import",
                     "Explicit reciprocal type imports resolve to unique public declarations in the same source-layout root. Verify build classpath and intended ownership; no architectural violation is inferred.")


def leads(root: Path, language: str, category: str) -> Iterator[Lead]:
    """Yield deterministic (rule, message, relative-path/1-based-line locations)."""
    if language not in ("go", "java") or category not in ("architecture", "unused"):
        raise ValueError("Expected go/java and architecture/unused")
    grammar = tree_sitter_go if language == "go" else tree_sitter_java
    parser = Parser(Language(grammar.language()))

    def parsed():
        for path, source in sources(root, files_for(root, ("." + language,))):
            tree = parser.parse(source).root_node
            if tree.has_error:
                raise ValueError(f"Unsupported {language} syntax in {path}")
            yield path, tree

    records = parsed()
    results = go_leads(records, category) if language == "go" else java_leads(records, category)
    yield from sorted(results, key=lambda lead: (lead[0], [(p.as_posix(), line) for p, line in lead[2]]))
