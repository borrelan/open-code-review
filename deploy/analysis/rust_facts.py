# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 alibaba/open-code-review Contributors

"""Syntax leads only. Never load a Cargo manifest or repository modules."""

import re
from collections import Counter

import tree_sitter_rust
from fact_sources import files_for, sources
from tree_sitter import Language, Parser, Query, QueryCursor

LANGUAGE = Language(tree_sitter_rust.language())
IDENTIFIERS = Query(LANGUAGE, "(identifier) @name")


def module(path):
    # Keep independent workspace members separate. Crate roots, binaries
    # and ambiguous dual foo.rs / foo/mod.rs files are not module candidates.
    root = next((p for p in path.parents if p.name == "src"), None)
    if root is None:
        return None
    parts = path.relative_to(root).with_suffix("").parts
    if parts in (("lib",), ("main",)) or parts[0] == "bin":
        return None
    return root, parts[:-1] if parts[-1] == "mod" else parts


def imports(argument, parent):
    stack = [(argument, ())]
    while stack:
        node, prefix = stack.pop()
        if node.type == "use_list":
            stack.extend((child, prefix) for child in node.named_children)
        elif node.type == "scoped_use_list":
            path = node.child_by_field_name("path")
            if path:
                stack.append((node.child_by_field_name("list"), prefix + tuple(path.text.decode().split("::"))))
        elif node.type == "use_as_clause":
            stack.append((node.child_by_field_name("path"), prefix))
        elif node.type in ("identifier", "scoped_identifier", "use_wildcard"):
            path = prefix + tuple(node.text.decode().split("::"))
            if path[0] == "crate":
                yield path[1:]
            elif path[0] == "super":
                yield parent[:-1] + path[1:]
            elif path[0] == "self":
                yield parent + path[1:]


def parse(parser, source):
    tree = parser.parse(source).root_node
    if not tree.has_error:
        return tree
    # The Rust grammar also treats the ordinary identifier in f(&raw)
    # as a pointer keyword. Escape only error sites followed by punctuation.
    offsets = set()
    for node in QueryCursor(Query(LANGUAGE, "(ERROR) @error")).captures(tree).get("error", []):
        start = node.start_byte
        if source[start:start+1] == b"&":
            start += 1
        if start and source[start-1:start] == b"&" and re.compile(rb"raw(?=\s*[.,;)\]\[?])").match(source, start):
            offsets.add(start)
    if not offsets:
        return tree
    chunks = []
    last = 0
    for offset in sorted(offsets):
        chunks.extend((source[last:offset], b"r#"))
        last = offset
    chunks.append(source[last:])
    return parser.parse(b"".join(chunks)).root_node


def leads(root, language, category):
    parser = Parser(LANGUAGE)
    names = Counter()
    candidates = []
    modules = Counter()
    edges = {}
    for path, source in sources(root, files_for(root, (".rs",))):
        tree = parse(parser, source)
        if tree.has_error:
            raise ValueError(f"Rust syntax unsupported in {path}")
        owner = module(path)
        if owner:
            modules[owner] += 1
        if category == "unused":
            ids = QueryCursor(IDENTIFIERS).captures(tree).get("name", [])
            names.update(n.text.removeprefix(b"r#") for n in ids)
            del ids
        for item in tree.named_children:
            prev = item.prev_named_sibling
            while prev and prev.type in ("line_comment", "block_comment"):
                prev = prev.prev_named_sibling
            if prev and prev.type == "attribute_item":
                continue
            line = item.start_point.row + 1
            if category == "unused" and item.type == "function_item":
                if any(c.type == "visibility_modifier" for c in item.named_children):
                    continue
                name = item.child_by_field_name("name").text.removeprefix(b"r#")
                if name != b"main":
                    candidates.append((name, path, line))
            elif category == "architecture" and owner and item.type == "use_declaration":
                for target in imports(item.child_by_field_name("argument"), owner[1]):
                    # Direct module import or import of an item from a module.
                    for parts in (target, target[:-1]):
                        if parts and parts != owner[1]:
                            edges.setdefault((owner, (owner[0], parts)), (path, line))
    for name, path, line in candidates:
        if names[name] == 1:
            yield ("rust-private-single-identifier",
                   "Private function name occurs once in exported Rust. Check generated references before removal.",
                   [(path, line)])
    for (src, dst), here in edges.items():
        if src < dst and modules[src] == modules[dst] == 1 and (dst, src) in edges:
            yield ("rust-reciprocal-import",
                   "Possible reciprocal module imports. Verify resolution and intended ownership.",
                   [here, edges[dst, src]])
