# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 alibaba/open-code-review Contributors

import tempfile
import unittest
from pathlib import Path

from go_java_facts import leads


class FactsTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="ocr-go-java-facts-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def write(self, path, source):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(source, encoding="utf-8")

    def test_go_reciprocal_structs_are_package_local_and_deterministic(self):
        self.write("p/b.go", "package p\ntype beta struct { a *alpha }\n")
        self.write("p/a.go", "package p\ntype alpha struct { b *beta }\n")
        result = list(leads(self.root, "go", "architecture"))
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0][0], "go-reciprocal-type-reference")
        self.assertEqual(result[0][2], [(Path("p/a.go"), 2), (Path("p/b.go"), 2)])
        self.assertEqual(result, list(leads(self.root, "go", "architecture")))

    def test_go_ambiguous_unresolved_qualified_and_self_references(self):
        self.write("p/a.go", 'package p\nimport "elsewhere"\n'
                   'type alpha struct { b elsewhere.beta; self *alpha }\n'
                   '// type beta struct { a *alpha }\n')
        self.write("other/b.go", "package p\ntype beta struct { a *alpha }\n")
        self.assertEqual(list(leads(self.root, "go", "architecture")), [])
        self.write("p/b.go", "package p\ntype beta struct { a *alpha }\n")
        self.write("p/duplicate.go", "package p\ntype beta struct { a *alpha }\n")
        self.write("p/a.go", "package p\ntype alpha struct { b *beta }\n")
        self.assertEqual(list(leads(self.root, "go", "architecture")), [])

    def test_go_unused_visibility_calls_comments_and_strings(self):
        self.write("p/a.go", 'package p\nfunc hidden() {}\nfunc Exported() {}\n'
                   'func main() {}\nfunc init() {}\nfunc called() {}\n'
                   '// hidden() is a comment\nvar text = "hidden"\n'
                   'func Use() { called() }\ntype value struct{}\n'
                   'func (v value) method() {}\n')
        result = list(leads(self.root, "go", "unused"))
        self.assertEqual([(r, loc) for r, _, loc in result],
                         [("go-private-single-identifier", [(Path("p/a.go"), 2)])])
        self.write("p/b.go", "package p\nfunc UseHidden() { hidden() }\n")
        self.assertEqual(list(leads(self.root, "go", "unused")), [])

    def test_go_generic_shadow_and_directives_are_not_candidates(self):
        self.write("p/a.go", "package p\ntype alpha[beta any] struct { b beta }\n"
                   "type beta struct { a *alpha[int] }\n//go:linkname hidden foreign\nfunc hidden() {}\n")
        self.assertEqual(list(leads(self.root, "go", "architecture")), [])
        self.assertEqual(list(leads(self.root, "go", "unused")), [])

    def test_java_reciprocal_imports_have_primary_and_related_locations(self):
        self.write("src/b/B.java", "package b;\nimport a.A;\npublic class B {}")
        self.write("src/a/A.java", "package a;\nimport b.B;\npublic class A {}")
        result = list(leads(self.root, "java", "architecture"))
        self.assertEqual([(r, loc) for r, _, loc in result],
                         [("java-reciprocal-import", [(Path("src/a/A.java"), 2), (Path("src/b/B.java"), 2)])])

    def test_java_unresolved_cross_project_wildcard_static_and_decoy_imports(self):
        self.write("one/a/A.java", 'package a;\nimport b.B;\npublic class A { String s = "import b.B;"; }')
        self.write("two/b/B.java", "package b;\nimport a.A;\npublic class B {}")
        self.assertEqual(list(leads(self.root, "java", "architecture")), [])
        self.write("one/b/B.java", "package b;\n// import a.A;\npublic class B {}")
        self.assertEqual(list(leads(self.root, "java", "architecture")), [])
        for declaration in ("import a.*;", "import static a.A.member;", "import missing.A;"):
            with self.subTest(declaration=declaration):
                self.write("one/b/B.java", f"package b;\n{declaration}\npublic class B {{}}")
                self.assertEqual(list(leads(self.root, "java", "architecture")), [])

    def test_java_duplicate_declarations_and_self_imports(self):
        self.write("a/A.java", "package a; import b.B; public class A {}")
        self.write("b/B.java", "package b; import a.A; public class B {}")
        self.write("b/Copy.java", "package b; public class B {}")
        self.assertEqual(list(leads(self.root, "java", "architecture")), [])
        (self.root / "b/Copy.java").unlink()
        self.write("b/B.java", "package b; import b.B; public class B {}")
        self.assertEqual(list(leads(self.root, "java", "architecture")), [])

    def test_java_conflicting_import_names_are_unresolved(self):
        self.write("a/A.java", "package a; import b.B; public class A {}")
        self.write("b/B.java", "package b; import a.A; import external.A; public class B {}")
        self.assertEqual(list(leads(self.root, "java", "architecture")), [])

    def test_workspace_plugins_and_configs_are_never_loaded(self):
        self.write("tree_sitter_java.py", "raise RuntimeError('workspace parser loaded')")
        self.write("sitecustomize.py", "raise RuntimeError('workspace hook loaded')")
        self.write("pom.xml", "not a build configuration")
        self.write("go.mod", "not a module configuration")
        self.write("A.java", "class A { private void hidden() {} }")
        self.assertEqual(len(list(leads(self.root, "java", "unused"))), 1)

    def test_java_private_unused_ignores_annotations_visibility_and_actual_calls(self):
        self.write("A.java", 'public class A {\nprivate void hidden() {}\n'
                   'public void exposed() {}\nvoid packageVisible() {}\n'
                   'protected void inherited() {}\n@Deprecated private void annotated() {}\n'
                   'private void used() {}\npublic void call() { used(); }\n'
                   '// hidden() is not a call\nString s = "hidden";\n}')
        result = list(leads(self.root, "java", "unused"))
        self.assertEqual([(r, loc) for r, _, loc in result],
                         [("java-private-single-identifier", [(Path("A.java"), 2)])])

    def test_malformed_utf8_and_syntax_raise_with_relative_path(self):
        for language, path, source in (("go", "broken.go", "package p\nfunc broken("),
                                       ("java", "Broken.java", "class Broken { void x( {")):
            with self.subTest(language=language):
                self.write(path, source)
                for category in ("architecture", "unused"):
                    with self.assertRaisesRegex(ValueError, path):
                        list(leads(self.root, language, category))
                (self.root / path).write_bytes(b"\xff")
                with self.assertRaisesRegex(ValueError, path):
                    list(leads(self.root, language, "unused"))

    def test_input_limits_and_symlinks_do_not_read_outside_root(self):
        with self.assertRaises(ValueError):
            list(leads(self.root, "python", "unused"))
        with self.assertRaises(ValueError):
            list(leads(self.root, "go", "other"))
        self.write("large.go", "x" * (4 * 1024 * 1024 + 1))
        with self.assertRaisesRegex(ValueError, "large.go"):
            list(leads(self.root, "go", "unused"))
        (self.root / "large.go").unlink()
        (self.root / "link.java").symlink_to(Path(__file__))
        with self.assertRaisesRegex(ValueError, "link.java"):
            list(leads(self.root, "java", "unused"))


if __name__ == "__main__":
    unittest.main()
