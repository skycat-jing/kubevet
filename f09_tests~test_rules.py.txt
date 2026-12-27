import unittest

from kubevet.rules import RULE_SEVERITY, analyse_document, sort_findings
from kubevet.yamlmini import parse_yaml


def findings_for(text):
    findings = []
    for document in parse_yaml(text):
        findings.extend(analyse_document(document))
    return findings


def rules_for(text):
    return sorted(f.rule for f in findings_for(text))


def deployment(container_lines, pod_lines=""):
    return (
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n"
        "  template:\n    spec:\n" + pod_lines + "      containers:\n" + container_lines
    )


class WorkloadRuleTests(unittest.TestCase):
    def test_clean_deployment(self):
        text = deployment(
            """        - name: web
          image: nginx:1.27
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
          resources:
            limits:
              cpu: 100m
          livenessProbe:
            httpGet:
              path: /healthz
              port: 80
          readinessProbe:
            httpGet:
              path: /healthz
              port: 80
""",
            "      automountServiceAccountToken: false\n",
        )
        self.assertEqual(findings_for(text), [])

    def test_privileged_container(self):
        text = deployment(
            """        - name: web
          image: nginx:1.27
          securityContext:
            privileged: true
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
          resources:
            limits:
              cpu: 100m
          livenessProbe: {}
          readinessProbe: {}
""",
            "      automountServiceAccountToken: false\n",
        )
        findings = findings_for(text)
        self.assertEqual([f.rule for f in findings], ["privileged-container"])
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("container web", findings[0].subject)

    def test_host_namespace_flags(self):
        text = "kind: Pod\nmetadata:\n  name: p\nspec:\n  hostNetwork: true\n  hostIPC: true\n  containers: []\n"
        rules = rules_for(text)
        self.assertEqual(rules.count("host-namespace"), 2)

    def test_host_path_volume(self):
        text = (
            "kind: Pod\nmetadata:\n  name: p\nspec:\n  containers: []\n"
            "  volumes:\n    - name: sock\n      hostPath:\n        path: /var/run/docker.sock\n"
        )
        findings = [f for f in findings_for(text) if f.rule == "host-path-volume"]
        self.assertEqual(len(findings), 1)
        self.assertIn("/var/run/docker.sock", findings[0].message)

    def test_dangerous_capability(self):
        text = deployment(
            """        - name: web
          image: nginx:1.27
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            capabilities:
              add: ["SYS_ADMIN", "CHOWN"]
          resources:
            limits:
              cpu: 100m
          livenessProbe: {}
          readinessProbe: {}
""",
            "      automountServiceAccountToken: false\n",
        )
        findings = findings_for(text)
        self.assertEqual([f.rule for f in findings], ["dangerous-capability"])
        self.assertIn("SYS_ADMIN", findings[0].message)
        self.assertNotIn("CHOWN", findings[0].message)

    def test_runs_as_root_explicit_zero(self):
        text = deployment(
            """        - name: web
          image: nginx:1.27
          securityContext:
            runAsUser: 0
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
          resources:
            limits:
              cpu: 100m
          livenessProbe: {}
          readinessProbe: {}
""",
            "      automountServiceAccountToken: false\n",
        )
        findings = [f for f in findings_for(text) if f.rule == "runs-as-root"]
        self.assertEqual(len(findings), 1)
        self.assertIn("runAsUser: 0", findings[0].message)

    def test_pod_level_run_as_non_root_satisfies_container(self):
        text = deployment(
            """        - name: web
          image: nginx:1.27
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
          resources:
            limits:
              cpu: 100m
          livenessProbe: {}
          readinessProbe: {}
""",
            "      automountServiceAccountToken: false\n      securityContext:\n        runAsNonRoot: true\n",
        )
        self.assertEqual(findings_for(text), [])

    def test_privilege_escalation_and_read_only_root(self):
        text = deployment(
            """        - name: web
          image: nginx:1.27
          securityContext:
            runAsNonRoot: true
            allowPrivilegeEscalation: true
          resources:
            limits:
              cpu: 100m
          livenessProbe: {}
          readinessProbe: {}
""",
            "      automountServiceAccountToken: false\n",
        )
        self.assertEqual(rules_for(text), ["privilege-escalation", "read-only-root-fs"])

    def test_image_tags(self):
        for image, expected in (("nginx", True), ("nginx:latest", True), ("nginx:1.27", False), ("registry:5000/nginx", True), ("registry:5000/nginx@sha256:abc", False)):
            text = deployment(
                f"""        - name: web
          image: {image}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
          resources:
            limits:
              cpu: 100m
          livenessProbe: {{}}
          readinessProbe: {{}}
""",
                "      automountServiceAccountToken: false\n",
            )
            self.assertEqual("image-tag-latest" in rules_for(text), expected, image)

    def test_missing_limits_and_probes(self):
        text = deployment(
            """        - name: web
          image: nginx:1.27
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
""",
            "      automountServiceAccountToken: false\n",
        )
        self.assertEqual(rules_for(text), ["missing-probes", "missing-resource-limits"])

    def test_job_does_not_need_probes(self):
        text = (
            "kind: Job\nmetadata:\n  name: migrate\nspec:\n  template:\n    spec:\n"
            "      automountServiceAccountToken: false\n      containers:\n        - name: migrate\n"
            "          image: migrate:1.4\n          securityContext:\n            allowPrivilegeEscalation: false\n"
            "            readOnlyRootFilesystem: true\n            runAsNonRoot: true\n"
            "          resources:\n            limits:\n              cpu: 100m\n"
        )
        self.assertEqual(findings_for(text), [])

    def test_cronjob_pod_spec_path(self):
        text = (
            "kind: CronJob\nmetadata:\n  name: nightly\nspec:\n  schedule: '0 3 * * *'\n"
            "  jobTemplate:\n    spec:\n      template:\n        spec:\n"
            "          hostNetwork: true\n          containers: []\n"
        )
        self.assertIn("host-namespace", rules_for(text))

    def test_plaintext_secret_env(self):
        text = deployment(
            """        - name: web
          image: nginx:1.27
          env:
            - name: DB_PASSWORD
              value: changeme
            - name: MODE
              value: production
            - name: API_TOKEN
              valueFrom:
                secretKeyRef:
                  name: api
                  key: token
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
          resources:
            limits:
              cpu: 100m
          livenessProbe: {}
          readinessProbe: {}
""",
            "      automountServiceAccountToken: false\n",
        )
        findings = [f for f in findings_for(text) if f.rule == "plaintext-secret-env"]
        self.assertEqual(len(findings), 1)
        self.assertIn("DB_PASSWORD", findings[0].message)
        self.assertNotIn("changeme", findings[0].message)

    def test_automount_token_and_host_port_and_seccomp(self):
        text = deployment(
            """        - name: web
          image: nginx:1.27
          ports:
            - containerPort: 80
              hostPort: 80
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            seccompProfile:
              type: Unconfined
          resources:
            limits:
              cpu: 100m
          livenessProbe: {}
          readinessProbe: {}
""",
        )
        self.assertEqual(
            rules_for(text),
            ["automount-token", "host-port", "seccomp-unconfined"],
        )

    def test_init_container_is_checked(self):
        text = deployment(
            """        - name: web
          image: nginx:1.27
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
          resources:
            limits:
              cpu: 100m
          livenessProbe: {}
          readinessProbe: {}
      initContainers:
        - name: init
          image: busybox:1.36
          securityContext:
            privileged: true
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
          resources:
            limits:
              cpu: 100m
""",
            "      automountServiceAccountToken: false\n",
        )
        self.assertEqual(rules_for(text), ["privileged-container"])


class RbacRuleTests(unittest.TestCase):
    def test_wildcard_role(self):
        text = (
            "kind: ClusterRole\nmetadata:\n  name: everything\nrules:\n"
            "  - apiGroups: ['']\n    resources: ['pods']\n    verbs: ['*']\n"
        )
        findings = findings_for(text)
        self.assertEqual([f.rule for f in findings], ["rbac-wildcard"])
        self.assertIn("verbs", findings[0].message)

    def test_narrow_role_is_clean(self):
        text = (
            "kind: Role\nmetadata:\n  name: reader\nrules:\n"
            "  - apiGroups: ['']\n    resources: ['pods', 'services']\n    verbs: ['get', 'list']\n"
        )
        self.assertEqual(findings_for(text), [])

    def test_cluster_admin_binding(self):
        text = (
            "kind: ClusterRoleBinding\nmetadata:\n  name: b\nroleRef:\n"
            "  kind: ClusterRole\n  name: cluster-admin\nsubjects:\n  - kind: User\n    name: alice\n"
        )
        self.assertEqual(rules_for(text), ["cluster-admin-binding"])

    def test_anonymous_binding(self):
        text = (
            "kind: RoleBinding\nmetadata:\n  name: b\nroleRef:\n  kind: Role\n  name: r\n"
            "subjects:\n  - kind: User\n    name: system:anonymous\n"
            "  - kind: Group\n    name: system:unauthenticated\n"
        )
        self.assertEqual(rules_for(text), ["anonymous-binding", "anonymous-binding"])

    def test_non_rbac_document_is_ignored(self):
        text = "kind: ConfigMap\nmetadata:\n  name: settings\ndata:\n  a: b\n"
        self.assertEqual(findings_for(text), [])


class MiscTests(unittest.TestCase):
    def test_every_rule_has_a_severity(self):
        self.assertTrue(all(sev in ("low", "medium", "high") for sev in RULE_SEVERITY.values()))

    def test_sort_findings(self):
        findings = findings_for(
            "kind: Pod\nmetadata:\n  name: p\nspec:\n  hostNetwork: true\n  containers: []\n"
        )
        ordered = sort_findings(findings)
        ranks = [{"low": 1, "medium": 2, "high": 3}[f.severity] for f in ordered]
        self.assertEqual(ranks, sorted(ranks, reverse=True))


if __name__ == "__main__":
    unittest.main()
