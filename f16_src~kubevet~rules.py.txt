"""Rules for kubevet: Kubernetes workload and RBAC checks."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

RULE_SEVERITY: Dict[str, str] = {
    "privileged-container": "high",
    "host-namespace": "high",
    "host-path-volume": "high",
    "dangerous-capability": "high",
    "rbac-wildcard": "high",
    "cluster-admin-binding": "high",
    "anonymous-binding": "high",
    "runs-as-root": "medium",
    "privilege-escalation": "medium",
    "plaintext-secret-env": "medium",
    "seccomp-unconfined": "medium",
    "image-tag-latest": "low",
    "missing-resource-limits": "low",
    "missing-probes": "low",
    "automount-token": "low",
    "read-only-root-fs": "low",
    "host-port": "low",
}

RULE_IDS = list(RULE_SEVERITY.keys())

WORKLOAD_KINDS = {
    "Pod",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "ReplicationController",
    "Job",
    "CronJob",
}

DANGEROUS_CAPABILITIES = {
    "ALL",
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "SYS_RAWIO",
    "DAC_READ_SEARCH",
    "SYS_BOOT",
    "MAC_ADMIN",
}

SECRET_ENV_NAME = re.compile(
    r"(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)",
    re.IGNORECASE,
)

RBAC_KINDS = {"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"}


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    line: int = 0
    subject: str = ""
    source: str = ""

    def as_dict(self) -> Dict[str, str]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "subject": self.subject,
            "source": self.source,
        }


def _finding(rule: str, message: str, subject: str) -> Finding:
    return Finding(rule=rule, severity=RULE_SEVERITY[rule], message=message, subject=subject)


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _str(value: Any) -> str:
    return value if isinstance(value, str) else ""


def pod_spec_of(doc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    kind = _str(doc.get("kind"))
    spec = _dict(doc.get("spec"))
    if kind == "Pod":
        return spec
    if kind in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job"):
        return _dict(_dict(spec.get("template")).get("spec")) or None
    if kind == "CronJob":
        job = _dict(_dict(spec.get("jobTemplate")).get("spec"))
        return _dict(_dict(job.get("template")).get("spec")) or None
    return None


def _containers(spec: Dict[str, Any]) -> List[tuple]:
    """Yield (field, index, container) for every container in a pod spec."""
    result = []
    for field in ("initContainers", "containers", "ephemeralContainers"):
        for index, container in enumerate(_list(spec.get(field))):
            if isinstance(container, dict):
                result.append((field, index, container))
    return result


def _analyse_workload(doc: Dict[str, Any], subject: str) -> List[Finding]:
    kind = _str(doc.get("kind"))
    spec = pod_spec_of(doc)
    if spec is None:
        return []
    findings: List[Finding] = []
    pod_sc = _dict(spec.get("securityContext"))

    for field in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.get(field) is True:
            findings.append(_finding("host-namespace", f"pod spec sets {field}: true", subject))

    for volume in _list(spec.get("volumes")):
        volume = _dict(volume)
        host_path = _dict(volume.get("hostPath"))
        if host_path:
            name = _str(volume.get("name")) or "?"
            path = _str(host_path.get("path")) or "?"
            findings.append(
                _finding("host-path-volume", f"volume {name} mounts hostPath {path}", subject)
            )

    if spec.get("automountServiceAccountToken") is not False:
        findings.append(
            _finding(
                "automount-token",
                "pod spec does not set automountServiceAccountToken: false",
                subject,
            )
        )

    if _dict(pod_sc.get("seccompProfile")).get("type") == "Unconfined":
        findings.append(_finding("seccomp-unconfined", "pod securityContext sets seccompProfile: Unconfined", subject))

    for field, _index, container in _containers(spec):
        name = _str(container.get("name")) or f"{field}[{_index}]"
        where = f"{subject} (container {name})"
        sc = _dict(container.get("securityContext"))

        if sc.get("privileged") is True:
            findings.append(_finding("privileged-container", f"container {name} runs privileged", where))

        capabilities = _list(_dict(sc.get("capabilities")).get("add"))
        dangerous = sorted(
            str(cap) for cap in capabilities if str(cap).upper() in DANGEROUS_CAPABILITIES
        )
        if dangerous:
            findings.append(
                _finding(
                    "dangerous-capability",
                    f"container {name} adds capability {', '.join(dangerous)}",
                    where,
                )
            )

        run_as_user = sc.get("runAsUser", pod_sc.get("runAsUser"))
        run_as_non_root = sc.get("runAsNonRoot", pod_sc.get("runAsNonRoot"))
        if run_as_user == 0:
            findings.append(_finding("runs-as-root", f"container {name} sets runAsUser: 0", where))
        elif run_as_non_root is not True:
            findings.append(
                _finding("runs-as-root", f"container {name} does not set runAsNonRoot: true", where)
            )

        if sc.get("allowPrivilegeEscalation") is not False:
            findings.append(
                _finding(
                    "privilege-escalation",
                    f"container {name} does not set allowPrivilegeEscalation: false",
                    where,
                )
            )

        if sc.get("readOnlyRootFilesystem") is not True:
            findings.append(
                _finding("read-only-root-fs", f"container {name} does not set readOnlyRootFilesystem: true", where)
            )

        if _dict(sc.get("seccompProfile")).get("type") == "Unconfined":
            findings.append(
                _finding("seccomp-unconfined", f"container {name} sets seccompProfile: Unconfined", where)
            )

        image = _str(container.get("image"))
        if image and "@" not in image:
            last = image.rsplit("/", 1)[-1]
            if ":" not in last:
                findings.append(
                    _finding("image-tag-latest", f"container {name} image has no tag: {image}", where)
                )
            elif last.rsplit(":", 1)[1] == "latest":
                findings.append(
                    _finding("image-tag-latest", f"container {name} image uses :latest: {image}", where)
                )

        limits = _dict(_dict(container.get("resources")).get("limits"))
        if not limits:
            findings.append(
                _finding("missing-resource-limits", f"container {name} has no resources.limits", where)
            )

        if field == "containers" and kind not in ("Job", "CronJob"):
            missing = [probe for probe in ("livenessProbe", "readinessProbe") if probe not in container]
            if missing:
                findings.append(
                    _finding(
                        "missing-probes",
                        f"container {name} has no {', '.join(missing)}",
                        where,
                    )
                )

        for port in _list(container.get("ports")):
            port = _dict(port)
            if port.get("hostPort") not in (None, 0, "0"):
                findings.append(
                    _finding(
                        "host-port",
                        f"container {name} binds hostPort {port.get('hostPort')}",
                        where,
                    )
                )

        for env in _list(container.get("env")):
            env = _dict(env)
            env_name = _str(env.get("name"))
            if "value" in env and env.get("value") is not None and SECRET_ENV_NAME.search(env_name):
                findings.append(
                    _finding(
                        "plaintext-secret-env",
                        f"env {env_name} has a literal value; use valueFrom.secretKeyRef instead",
                        where,
                    )
                )

    return findings


def _contains(value: Any, needle: str) -> bool:
    if isinstance(value, str):
        return value == needle
    if isinstance(value, list):
        return any(_contains(item, needle) for item in value)
    return False


def _analyse_rbac(doc: Dict[str, Any], subject: str) -> List[Finding]:
    kind = _str(doc.get("kind"))
    findings: List[Finding] = []

    if kind in ("Role", "ClusterRole"):
        for index, rule in enumerate(_list(doc.get("rules"))):
            rule = _dict(rule)
            wildcards = [
                field
                for field in ("verbs", "resources", "apiGroups")
                if _contains(rule.get(field), "*")
            ]
            if wildcards:
                findings.append(
                    _finding(
                        "rbac-wildcard",
                        f"rule {index} uses a wildcard in {', '.join(wildcards)}",
                        subject,
                    )
                )

    if kind in ("RoleBinding", "ClusterRoleBinding"):
        role_ref = _dict(doc.get("roleRef"))
        if _str(role_ref.get("name")) == "cluster-admin":
            findings.append(
                _finding("cluster-admin-binding", "binds the cluster-admin ClusterRole", subject)
            )
        for subject_entry in _list(doc.get("subjects")):
            subject_entry = _dict(subject_entry)
            entry_kind = _str(subject_entry.get("kind"))
            entry_name = _str(subject_entry.get("name"))
            if (entry_kind == "User" and entry_name == "system:anonymous") or (
                entry_kind == "Group" and entry_name == "system:unauthenticated"
            ):
                findings.append(
                    _finding(
                        "anonymous-binding",
                        f"grants access to {entry_kind} {entry_name}",
                        subject,
                    )
                )

    return findings


def analyse_document(doc: Any) -> List[Finding]:
    if not isinstance(doc, dict):
        return []
    kind = _str(doc.get("kind"))
    metadata = _dict(doc.get("metadata"))
    name = _str(metadata.get("name")) or "(unnamed)"
    subject = f"{kind}/{name}" if kind else name
    findings: List[Finding] = []
    if kind in WORKLOAD_KINDS:
        findings.extend(_analyse_workload(doc, subject))
    if kind in RBAC_KINDS:
        findings.extend(_analyse_rbac(doc, subject))
    return findings


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.source, f.subject, f.rule),
    )
