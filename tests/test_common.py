import io
import unittest
from contextlib import redirect_stderr, redirect_stdout

from repo_lib import common


def _stderr(fn, *args):
    err = io.StringIO()
    with redirect_stderr(err):
        fn(*args)
    return err.getvalue()


class LevelPrefixTest(unittest.TestCase):
    def test_error_is_prefixed(self):
        self.assertEqual(_stderr(common.error, "boom"), "error: boom\n")

    def test_warn_is_prefixed(self):
        self.assertEqual(_stderr(common.warn, "careful"), "warning: careful\n")

    def test_info_carries_no_level_prefix(self):
        # The whole point: routine output is the message and nothing else.
        self.assertEqual(_stderr(common.info, "Checking owner/repo..."), "Checking owner/repo...\n")

    def test_every_level_goes_to_stderr_not_stdout(self):
        for fn, arg in ((common.error, "e"), (common.warn, "w"), (common.info, "i")):
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                fn(arg)
            self.assertEqual(out.getvalue(), "", fn.__name__)


class ErrorLinesTest(unittest.TestCase):
    def test_only_the_headline_is_prefixed_details_are_indented(self):
        # Relaying a multi-line gh error: the headline is the error, the
        # detail lines nest under it without a second "error:" on each.
        got = _stderr(common.error_lines, "could not read owner/repo:", "line one\nline two")
        self.assertEqual(got, "error: could not read owner/repo:\n  line one\n  line two\n")

    def test_none_detail_prints_just_the_headline(self):
        self.assertEqual(_stderr(common.error_lines, "headline", None), "error: headline\n")


class AdviceTest(unittest.TestCase):
    def test_a_finding_says_whether_it_clears_and_what_fixes_it(self):
        self.assertEqual(
            common.finding("it broke.", "mend it."),
            "it broke.\n  Temporary: no, it stays until fixed.\n  To fix: mend it.",
        )

    def test_a_failed_call_says_whether_it_clears(self):
        for text, said in (
            ("failed to set secret: HTTP 500 (https://api.github.com/x)", "Temporary: yes, a fault at GitHub's end."),
            ("gh: API rate limit exceeded (HTTP 403)", "Temporary: yes, GitHub's request limit."),
            ("gh: Too Many Requests (HTTP 429)", "Temporary: yes, GitHub's request limit."),
            ("error connecting to api.github.com", "Temporary: probably,"),
            ("gh: Bad credentials (HTTP 401)", "Temporary: no. Run `gh auth login`"),
            ("gh: Resource not accessible (HTTP 403)", "Temporary: no, GitHub refused it."),
        ):
            with self.subTest(text):
                got = _stderr(common.error_lines, "could not do it:", text)
                self.assertTrue(got.startswith(f"error: could not do it:\n  {text}\n  {said}"), got)

    def test_a_failure_that_says_nothing_of_the_kind_gets_no_guess(self):
        got = _stderr(common.error_lines, "could not do it:", "gh: Not Found (HTTP 404)")
        self.assertEqual(got, "error: could not do it:\n  gh: Not Found (HTTP 404)\n")


class WarnLinesTest(unittest.TestCase):
    def test_the_headline_is_a_warning_and_details_are_indented(self):
        # The error_lines shape at warning level, for a failure the run
        # carries on past -- gh's own wording kept intact under it.
        got = _stderr(common.warn_lines, "could not check this token:", "line one\nline two")
        self.assertEqual(got, "warning: could not check this token:\n  line one\n  line two\n")

    def test_none_detail_prints_just_the_headline(self):
        self.assertEqual(_stderr(common.warn_lines, "headline", None), "warning: headline\n")


if __name__ == "__main__":
    unittest.main()
