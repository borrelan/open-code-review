# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 alibaba/open-code-review Contributors

import pathlib
import tempfile
import unittest
from unittest.mock import patch

from python_dart_facts import leads


class FactsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)

    def write(self, path, text):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")

    def test_python_reciprocal_and_decoys(self):
        self.write("pkg/__init__.py", "")
        self.write("pkg/a.py", "# from .z import x\nfrom .b import value\nvalue = 1\n")
        self.write("pkg/b.py", 'from .a import value\ntext = "from .z import x"\n')
        self.assertEqual(list(leads(self.root, "python", "architecture")), [
            ("python-reciprocal-import", "Reciprocal explicit relative imports in exported source; verify runtime resolution and intended dependency direction.",
             [(pathlib.Path("pkg/a.py"), 2), (pathlib.Path("pkg/b.py"), 1)])])

    def test_python_ambiguous_unresolved_self_and_project_isolation(self):
        for project in ("one", "two"):
            self.write(project + "/pkg/__init__.py", "")
        self.write("one/pkg/a.py", "from .b import x\nfrom .a import x\nfrom .missing import x\n")
        self.write("two/pkg/b.py", "from .a import x\n")
        self.assertEqual(list(leads(self.root, "python", "architecture")), [])
        self.write("one/pkg/b.py", "from .a import x\n")
        self.write("one/pkg/b/__init__.py", "from ..a import x\n")
        self.assertEqual(list(leads(self.root, "python", "architecture")), [])

    def test_dart_reciprocal_and_decoys(self):
        self.write("lib/a.dart", "// import 'z.dart';\nimport 'b.dart';\n")
        self.write("lib/b.dart", "import './a.dart';\nconst s = \"import 'z.dart';\";\n")
        result = list(leads(self.root, "dart", "architecture"))
        self.assertEqual(result, [("dart-reciprocal-import", "Reciprocal explicit relative imports in exported source; verify runtime resolution and intended dependency direction.",
                                  [(pathlib.Path("lib/a.dart"), 2), (pathlib.Path("lib/b.dart"), 1)])])
        self.assertEqual(result, list(leads(self.root, "dart", "architecture")))

    def test_dart_unresolved_self_conditional_and_separate_paths(self):
        self.write("one/a.dart", "import 'b.dart';\nimport 'a.dart';\nimport 'missing.dart';\n")
        self.write("two/b.dart", "import 'a.dart';\n")
        self.write("one/b.dart", "import 'a.dart' if (dart.library.io) 'other.dart';\n")
        self.assertEqual(list(leads(self.root, "dart", "architecture")), [])

    def test_python_unused_visibility_references_decorators_and_scope(self):
        self.write("one/pkg/__init__.py", "")
        self.write("two/pkg/__init__.py", "")
        self.write("one/pkg/a.py", "# _alone\ndef _alone(): return '_alone'\ndef public(): pass\ndef __special__(): pass\ndef _used(): pass\n_used()\n@register\ndef _registered(): pass\nclass C:\n def _method(self): pass\n")
        self.write("two/pkg/a.py", "def _alone(): pass\n_alone()\n")
        result = list(leads(self.root, "python", "unused"))
        self.assertEqual([(rule, places) for rule, _, places in result], [
            ("python-private-single-identifier", [(pathlib.Path("one/pkg/a.py"), 2)])])
        self.write("one/pkg/consumer.py", "import a\na._alone()\n")
        self.assertEqual(list(leads(self.root, "python", "unused")), [])

    def test_dart_unused_visibility_references_and_parts(self):
        self.write("a.dart", "// _alone\nint _alone() => 1;\nvoid public() {}\nvoid _used() {}\nvoid run() { _used(); }\nclass C { void _method() {} }\n")
        self.write("other.dart", "void _alone() {}\nvoid run() { _alone(); }\n")
        result = list(leads(self.root, "dart", "unused"))
        self.assertEqual([(rule, places) for rule, _, places in result], [
            ("dart-private-single-identifier", [(pathlib.Path("a.dart"), 2)])])
        self.write("a.dart", "part 'other.dart';\nvoid _alone() {}\n")
        self.assertEqual(list(leads(self.root, "dart", "unused")), [])

    def test_malformed_inputs_fail_with_path_for_both_categories(self):
        for language, suffix, source in (("python", "py", "def broken(:\n"), ("dart", "dart", "void broken( {")):
            self.write("broken." + suffix, source)
            for category in ("architecture", "unused"):
                with self.subTest(language=language, category=category):
                    with self.assertRaisesRegex(ValueError, "broken\\." + suffix):
                        list(leads(self.root, language, category))

    def test_symlink_and_invalid_selection(self):
        self.write("pkg/__init__.py", "")
        self.write("pkg/a.py", "def _hidden(): pass\n")
        (self.root / "pkg/alias.py").symlink_to(self.root / "pkg/a.py")
        with self.assertRaisesRegex(ValueError, "alias.py"):
            list(leads(self.root, "python", "unused"))
        (self.root / "pkg/alias.py").unlink()
        result = list(leads(self.root, "python", "unused"))
        self.assertEqual([places for _, _, places in result], [[(pathlib.Path("pkg/a.py"), 1)]])
        for language, category in (("other", "unused"), ("python", "other")):
            with self.assertRaises(ValueError):
                list(leads(self.root, language, category))

    def test_decorated_external_and_exported_functions_are_not_unused(self):
        self.write("a.dart", "@pragma('vm:entry-point')\nvoid _entry() {}\nexternal void _native();\n")
        self.write("pkg/__init__.py", "")
        self.write("pkg/a.py", "__all__ = ['_exported']\ndef _exported(): pass\n")
        for language in ("python", "dart"):
            self.assertEqual(list(leads(self.root, language, "unused")), [])

    def test_invalid_encoding_and_byte_bounds(self):
        self.write("a.dart", "void _candidate() {}\n")
        with patch("fact_sources.MAX_FILE_BYTES", 8):
            with self.assertRaisesRegex(ValueError, "a\\.dart"):
                list(leads(self.root, "dart", "unused"))
        with patch("fact_sources.MAX_TOTAL_BYTES", 8):
            with self.assertRaisesRegex(ValueError, "a\\.dart"):
                list(leads(self.root, "dart", "architecture"))
        (self.root / "a.dart").write_bytes(b"\xff")
        with self.assertRaisesRegex(ValueError, "a\\.dart"):
            list(leads(self.root, "dart", "unused"))


if __name__ == "__main__":
    unittest.main()
