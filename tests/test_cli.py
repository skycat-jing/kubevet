import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from kubevet.cli import main

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")


class CliTests(unittest.TestCase):
    def run_cli(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def write(self, text, suffix=".yaml"):
        handle, path = tempfile.mkstemp(suffix=suffix)
        os.write(handle, text.encode("utf-8"))
        os.close(handle)
        self.addCleanup(os.unlink, path)
        return path

    def test_examples_exit_one(self):
        code, out, _ = self.run_cli([EXAMPLES])
        self.assertEqual(code, 1)
        self.assertIn("privileged-container", out)
        self.assertIn("rbac-wildcard", out)
        self.assertIn("cluster-admin-binding", out)

    def test_clean_example_exit_zero(self):
        code, out, _ = self.run_cli([os.path.join(EXAMPLES, "clean.yaml")])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_fail_on_never(self):
        code, _, _ = self.run_cli([EXAMPLES, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_fail_on_medium(self):
        path = self.write(
            "kind: Pod\nmetadata:\n  name: p\nspec:\n  automountServiceAccountToken: false\n"
            "  containers:\n    - name: c\n      image: nginx:1.27\n      securityContext:\n"
            "        allowPrivilegeEscalation: false\n        readOnlyRootFilesystem: true\n"
            "        runAsNonRoot: true\n      resources:\n        limits:\n          cpu: 100m\n"
            "      livenessProbe: {}\n      readinessProbe: {}\n      env:\n        - name: API_KEY\n          value: x\n"
        )
        code, _, _ = self.run_cli([path])
        self.assertEqual(code, 0)
        code, out, _ = self.run_cli([path, "--fail-on", "medium"])
        self.assertEqual(code, 1)
        self.assertIn("plaintext-secret-env", out)

    def test_json_output(self):
        code, out, _ = self.run_cli([EXAMPLES, "--format", "json"])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertGreater(payload["documents_scanned"], 0)
        self.assertGreater(payload["summary"]["high"], 0)
        self.assertTrue(any(f["rule"] == "host-path-volume" for f in payload["findings"]))
        self.assertTrue(all(f["source"] for f in payload["findings"]))

    def test_list_rules(self):
        code, out, _ = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("privileged-container", out)
        self.assertIn("rbac-wildcard", out)

    def test_missing_file_exits_two(self):
        code, _, err = self.run_cli(["/nonexistent/manifest.yaml"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_broken_yaml_is_reported_and_others_continue(self):
        bad = self.write("kind: Pod\n\tname: web\n")
        code, out, err = self.run_cli([bad, os.path.join(EXAMPLES, "clean.yaml")])
        self.assertEqual(code, 0)
        self.assertIn("tab indentation", err)
        self.assertIn("no findings", out)

    def test_empty_file_exits_two(self):
        path = self.write("# nothing here\n")
        code, _, err = self.run_cli([path])
        self.assertEqual(code, 2)
        self.assertIn("no YAML document", err)

    def test_directory_picks_yaml_only(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(os.rmdir, folder)
        yaml_path = os.path.join(folder, "pod.yaml")
        other_path = os.path.join(folder, "notes.txt")
        with open(yaml_path, "w", encoding="utf-8") as handle:
            handle.write("kind: Pod\nmetadata:\n  name: p\nspec:\n  hostNetwork: true\n  containers: []\n")
        with open(other_path, "w", encoding="utf-8") as handle:
            handle.write("not yaml")
        self.addCleanup(os.unlink, yaml_path)
        self.addCleanup(os.unlink, other_path)
        code, out, _ = self.run_cli([folder])
        self.assertEqual(code, 1)
        self.assertIn("host-namespace", out)


if __name__ == "__main__":
    unittest.main()
