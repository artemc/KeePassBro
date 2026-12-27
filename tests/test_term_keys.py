"""Keys named inside phrases are painted like the choices."""

import io
import unittest

from keepassbro import term
from keepassbro.prompt import LOCKED_TEXT, Prompter


class PaintKeysTests(unittest.TestCase):
    def test_only_whole_keys_are_painted_and_the_text_is_kept(self):
        cases = (
            ("To allow, press y or h, then type the PIN.", ("y", "h"), None,
             "To allow, press \x1b[36my\x1b[0m or \x1b[36mh\x1b[0m, then type the PIN."),
            ("PIN to allow once (n: deny): ", ("n",), None,
             "PIN to allow once (\x1b[36mn\x1b[0m: deny): "),
            ("Type ? for commands, Ctrl+C to stop.", ("?", "Ctrl+C"), None,
             "Type \x1b[36m?\x1b[0m for commands, \x1b[36mCtrl+C\x1b[0m to stop."),
            ("h is not here.", ("h",), "33", "\x1b[36mh\x1b[0m\x1b[33m is not here.\x1b[0m"),
        )
        for text, keys, base, painted in cases:
            with self.subTest(text=text):
                self.assertEqual(term.paint_keys(text, keys, True, base), painted)
                self.assertEqual(term.paint_keys(text, keys, False, base), text)

    def test_only_the_project_stands_out_in_the_header(self):
        prompter = Prompter(io.StringIO(), io.StringIO())
        prompter._color = True
        request = {"agent": "Claude", "place": "shop/fix-refunds", "why": "go", "env": {"A": "b/c"}}
        self.assertTrue(
            prompter._header_lines(request)[0].startswith(
                "  Claude [\x1b[1mshop/fix-refunds\x1b[0m] wants to go  "
            )
        )

    def test_locked_notice_is_painted_but_other_statuses_are_not(self):
        output = io.StringIO()
        prompter = Prompter(io.StringIO(), output)
        prompter._color = True
        prompter.rejected(1, LOCKED_TEXT)
        prompter.status("!", "#2 type u to unlock", "2")
        first, second = [row for row in output.getvalue().splitlines() if "unlock" in row]
        self.assertIn("type \x1b[36mu\x1b[0m to unlock", first)
        self.assertIn("type u to unlock", second)


if __name__ == "__main__":
    unittest.main()
