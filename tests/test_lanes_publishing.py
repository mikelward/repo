"""Pins what keeps ci.yml's trusted `lanes` status from being forged: under
pull_request_target a job that runs the pull request's code must hold no
secret, and every checkout must name the merge ref (the default is main's tip,
so a missing one would test main and pass). Neither mistake turns a job red."""

import pathlib
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
JOBS = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]


class LanesPublishingTest(unittest.TestCase):
    def test_only_init_and_finalize_read_the_key_and_only_from_mains_copy(self):
        holders = [n for n, job in JOBS.items() if "environment" in job or "secrets." in str(job)]
        self.assertEqual(holders, ["init", "finalize"])
        for job in (JOBS[n] for n in holders):
            self.assertEqual(job["environment"], "lanes")
            self.assertIn("github.ref == 'refs/heads/main'", job["if"])
            self.assertFalse([step for step in job["steps"] if "run" in step])

    def test_every_checkout_names_the_merge_ref(self):
        checkouts = [
            step
            for job in JOBS.values()
            for step in job["steps"]
            if step.get("uses", "").startswith("actions/checkout@")
        ]
        self.assertTrue(checkouts)
        for step in checkouts:
            self.assertIn("format('refs/pull/{0}/merge'", step["with"]["ref"])

    def test_the_required_lanes_job_is_never_skipped(self):
        self.assertEqual(JOBS["lanes"]["if"], "always()")


if __name__ == "__main__":
    unittest.main()
