import unittest
from unittest.mock import patch

from laboratoire.collecter_demo import call_wsb, select_environment


class DemoLauncherTests(unittest.TestCase):
    sandbox_id = "0a7333d3-2fd4-4c1d-a371-46dc4aeb171d"

    def test_unique_session_selected(self):
        self.assertEqual(select_environment({"WindowsSandboxEnvironments": [{"Id": self.sandbox_id}]}), self.sandbox_id)

    def test_no_session_does_not_start_or_close_anything(self):
        with self.assertRaisesRegex(ValueError, "Ouvrez Windows Sandbox"):
            select_environment({"WindowsSandboxEnvironments": []})

    def test_ambiguous_or_unavailable_session_rejected(self):
        payload = {"WindowsSandboxEnvironments": [{"Id": self.sandbox_id}, {"Id": "11111111-1111-4111-8111-111111111111"}]}
        with self.assertRaisesRegex(ValueError, "Plusieurs"):
            select_environment(payload)
        self.assertEqual(select_environment(payload, self.sandbox_id), self.sandbox_id)
        with self.assertRaisesRegex(ValueError, "pas en cours"):
            select_environment(payload, "22222222-2222-4222-8222-222222222222")

    def test_guest_error_is_not_reported_as_success(self):
        with patch("laboratoire.collecter_demo.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = '{"ExitCode":1}'
            run.return_value.stderr = ""
            with self.assertRaisesRegex(ValueError, "échoué"):
                call_wsb("wsb", "exec")


if __name__ == "__main__":
    unittest.main()
