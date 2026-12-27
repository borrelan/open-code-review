# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 alibaba/open-code-review Contributors

import tempfile
import unittest
from pathlib import Path

from web_facts import leads


class WebFactsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def facts(self, category):
        return list(leads(self.root, "web", category))

    def test_reciprocal_mixed_language_imports_and_locations(self):
        self.write("b.ts", 'export { value } from "./a.jsx";\n')
        self.write("a.jsx", '// import "./decoy"\nimport "./b";\nexport const value = <div/>;\n')
        self.assertEqual(self.facts("architecture"), [
            ("web-reciprocal-import", "Resolved relative imports are reciprocal in the exported web source. Verify intended dependency ownership; this is not an architectural violation.",
             [(Path("a.jsx"), 2), (Path("b.ts"), 1)])])

    def test_ambiguous_unresolved_self_and_decoy_imports(self):
        self.write("a.ts", 'import "./b"; import "./missing"; import "./a";\nconst text = \'import "./c"\'; // import "./c"\n')
        self.write("b.ts", 'import "./a";')
        self.write("b.js", 'import "./a";')
        self.write("c.ts", 'import "./a";')
        self.assertEqual(self.facts("architecture"), [])

    def test_relative_paths_do_not_collide_across_projects(self):
        self.write("one/a.ts", 'import "./b";')
        self.write("two/b.ts", 'import "./a";')
        self.assertEqual(self.facts("architecture"), [])
        self.write("one/b.ts", 'import "./a";')
        self.assertEqual(self.facts("architecture")[0][2],
                         [(Path("one/a.ts"), 1), (Path("one/b.ts"), 1)])

    def test_extension_substitution_and_index_are_unique(self):
        self.write("a.mts", 'import "./folder";')
        self.write("folder/index.ts", 'import "../a.mjs";')
        self.assertEqual(len(self.facts("architecture")), 1)
        self.write("a.mjs", 'export {};')
        self.assertEqual(self.facts("architecture"), [])

    def test_unused_functions_visibility_and_real_references(self):
        self.write("module.tsx", '''export {};
function candidate() {} // candidate
const text = "candidate";
export function visible() {}
function exportedLater() {}
export { exportedLater };
function used() {}
const reference = {used};
function recursive() { recursive(); }
function interpolated() {}
const template = `${interpolated()}`;
class Owner { method() {} }
''')
        facts = self.facts("unused")
        self.assertEqual([(rule, places) for rule, _, places in facts], [
            ("web-private-single-identifier", [(Path("module.tsx"), 2)])])
        self.assertIn("candidate", facts[0][1])

    def test_all_web_extensions_and_deterministic_order(self):
        for extension in reversed((".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")):
            self.write("file" + extension, 'export {};\nfunction helper() {}\n')
        facts = self.facts("unused")
        self.assertEqual(len(facts), 8)
        self.assertEqual([places[0][0] for _, _, places in facts],
                         sorted(Path("file" + ext) for ext in (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")))

    def test_script_globals_dynamic_lookup_and_escaped_identifiers(self):
        self.write("script.js", 'function globalCallback() {}')
        self.write("dynamic.ts", 'export {}; function hidden() {} eval("hidden()");')
        self.write("escaped.ts", r'export {}; function hidden() {} h\u0069dden();')
        self.assertEqual(self.facts("unused"), [])

    def test_malformed_source_fails_with_relative_path(self):
        self.write("bad.ts", 'export function broken( {')
        for category in ("architecture", "unused"):
            with self.subTest(category=category), self.assertRaisesRegex(ValueError, "bad.ts"):
                self.facts(category)

    def test_symlink_source_is_not_read(self):
        outside = self.root.parent / (self.root.name + "-outside.ts")
        outside.write_text("malformed {", encoding="utf-8")
        self.addCleanup(outside.unlink)
        (self.root / "linked.ts").symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "linked.ts"):
            self.facts("architecture")

    def test_arguments_are_explicit(self):
        for language, category in (("typescript", "unused"), ("web", "other")):
            with self.subTest(language=language, category=category), self.assertRaises(ValueError):
                list(leads(self.root, language, category))


if __name__ == "__main__":
    unittest.main()
