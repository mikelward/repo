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

    def test_finalize_publishes_a_verdict_however_the_other_jobs_ended(self):
        finalize = JOBS["finalize"]
        self.assertIn("!cancelled()", finalize["if"])
        self.assertEqual(set(finalize["needs"]), set(JOBS) - {"finalize"})
        results = next(step["with"]["results"] for step in finalize["steps"] if "results" in step.get("with", {}))
        for name in set(finalize["needs"]) - {"init", "classify"}:
            self.assertIn(f"{name}=${{{{ needs.{name}.result }}}}", results)

    def test_a_pull_request_starts_one_run_from_mains_copy(self):
        # PyYAML reads the bare key `on` as True.
        triggers = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))[True]
        self.assertIn("pull_request_target", triggers)
        self.assertNotIn("pull_request", triggers)


if __name__ == "__main__":
    unittest.main()
