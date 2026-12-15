import ipaddress
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from models.validation_result import ValidationFinding


class ProxyValidator:
    """
    Low-risk forward-proxy validation.

    The validator performs one unauthenticated HEAD request through the
    discovered proxy to a configured benign HTTP URL. It does not attempt
    credentials, internal destinations, CONNECT tunnelling, brute force,
    bypasses, or exploitation.
    """

    def __init__(
        self,
        policy: dict[str, Any] | None = None,
    ):
        self.policy = policy or {}

    def validate(
        self,
        host: str,
        service: dict[str, Any],
        validation_dir: Path,
        redact_text,
    ) -> tuple[list[ValidationFinding], list[str], list[str]]:
        findings: list[ValidationFinding] = []
        errors: list[str] = []
        raw_files: list[str] = []

        if not bool(
            self.policy.get(
                "enabled",
                True,
            )
        ):
            findings.append(
                self._finding(
                    host=host,
                    service=service,
                    status="OBSERVED",
                    severity="info",
                    confidence="HIGH",
                    name="Forward proxy identified",
                    evidence=[
                        (
                            "Forward proxy validation is disabled by "
                            "config/validation_policy.yaml."
                        )
                    ],
                )
            )
            return findings, errors, raw_files

        curl = shutil.which("curl")

        if curl is None:
            errors.append(
                "curl executable not found; dedicated proxy validation skipped."
            )
            return findings, errors, raw_files

        port = service.get("port")
        if port is None:
            errors.append(
                "Proxy validation skipped because the service port is missing."
            )
            return findings, errors, raw_files

        self._validate_private_host(host)

        test_url = str(
            self.policy.get(
                "test_url",
                "http://example.com/",
            )
        ).strip()

        self._validate_test_url(test_url)

        timeout_seconds = int(
            self.policy.get(
                "timeout_seconds",
                15,
            )
        )

        proxy_url = f"http://{host}:{port}"

        command = [
            curl,
            "--proxy",
            proxy_url,
            "--head",
            "--silent",
            "--show-error",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            "--max-time",
            str(timeout_seconds),
            test_url,
        ]

        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout_seconds + 5,
                shell=False,
            )
        except subprocess.TimeoutExpired:
            findings.append(
                self._finding(
                    host=host,
                    service=service,
                    status="ERROR",
                    severity="info",
                    confidence="LOW",
                    name="Proxy validation timed out",
                    evidence=[
                        (
                            "The low-risk proxy HEAD request did not complete "
                            f"within {timeout_seconds} seconds."
                        )
                    ],
                )
            )
            return findings, errors, raw_files
        except Exception as error:
            errors.append(
                redact_text(
                    f"Proxy validation failed: {type(error).__name__}: {error}"
                )
            )
            return findings, errors, raw_files

        http_code = (
            completed.stdout
            or ""
        ).strip()

        stderr = redact_text(
            (
                completed.stderr
                or ""
            ).strip()
        )

        finding = self._classify_result(
            host=host,
            service=service,
            http_code=http_code,
            return_code=completed.returncode,
            stderr=stderr,
            test_url=test_url,
        )

        findings.append(finding)

        output_file = (
            Path(validation_dir)
            / (
                "proxy_"
                f"{host.replace(':', '_')}_"
                f"{port}.json"
            )
        )

        payload = {
            "host": host,
            "port": port,
            "test_url": test_url,
            "http_code": http_code,
            "return_code": completed.returncode,
            "stderr": stderr,
            "status": finding.status,
            "severity": finding.severity,
            "confidence": finding.confidence,
            "name": finding.name,
            "evidence": finding.evidence,
        }

        output_file.write_text(
            json.dumps(
                payload,
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )

        raw_files.append(
            str(output_file)
        )

        return findings, errors, raw_files

    def _classify_result(
        self,
        host: str,
        service: dict[str, Any],
        http_code: str,
        return_code: int,
        stderr: str,
        test_url: str,
    ) -> ValidationFinding:
        evidence = [
            (
                "PenAssist sent one unauthenticated HEAD request through "
                "the discovered forward proxy to the configured benign "
                f"test destination: {test_url}"
            )
        ]

        if http_code:
            evidence.append(
                f"Proxy response HTTP status: {http_code}"
            )

        if stderr:
            evidence.append(
                f"curl diagnostic: {stderr}"
            )

        try:
            status_code = int(http_code)
        except (TypeError, ValueError):
            status_code = 0

        if (
            return_code == 0
            and 200 <= status_code < 400
        ):
            return self._finding(
                host=host,
                service=service,
                status="MATCHED",
                severity="medium",
                confidence="HIGH",
                name="Unauthenticated forward-proxy request permitted",
                evidence=evidence
                + [
                    (
                        "The proxy relayed the configured public HTTP "
                        "request without credentials. Confirm whether this "
                        "behavior is intended and restricted by source ACLs."
                    )
                ],
            )

        if status_code == 407:
            return self._finding(
                host=host,
                service=service,
                status="NO_FINDING",
                severity="info",
                confidence="HIGH",
                name="Proxy authentication required for test request",
                evidence=evidence,
            )

        if status_code == 403:
            return self._finding(
                host=host,
                service=service,
                status="NO_FINDING",
                severity="info",
                confidence="HIGH",
                name="Proxy denied unauthenticated test request",
                evidence=evidence,
            )

        if return_code != 0 or status_code == 0:
            return self._finding(
                host=host,
                service=service,
                status="ERROR",
                severity="info",
                confidence="LOW",
                name="Proxy validation could not determine access policy",
                evidence=evidence,
            )

        return self._finding(
            host=host,
            service=service,
            status="OBSERVED",
            severity="info",
            confidence="MEDIUM",
            name="Proxy returned an inconclusive response",
            evidence=evidence,
        )

    def _finding(
        self,
        host: str,
        service: dict[str, Any],
        status: str,
        severity: str,
        confidence: str,
        name: str,
        evidence: list[str],
    ) -> ValidationFinding:
        return ValidationFinding(
            source="proxy",
            host=host,
            port=service.get("port"),
            protocol=str(
                service.get(
                    "protocol",
                    "tcp",
                )
            ),
            service=(
                str(
                    service.get(
                        "product",
                        "",
                    )
                    or service.get(
                        "service",
                        "",
                    )
                    or "forward proxy"
                )
            ),
            check_id="proxy-access-control",
            name=name,
            severity=severity,
            status=status,
            confidence=confidence,
            evidence=evidence,
            tags=[
                "proxy",
                "access-control",
                "low-risk-validation",
            ],
        )

    def _validate_private_host(
        self,
        host: str,
    ) -> None:
        ip = ipaddress.ip_address(host)

        if (
            not ip.is_private
            or ip.is_loopback
            or ip.is_multicast
            or ip.is_unspecified
        ):
            raise ValueError(
                "ProxyValidator only accepts private lab IP targets."
            )

    def _validate_test_url(
        self,
        test_url: str,
    ) -> None:
        parsed = urlparse(test_url)

        if parsed.scheme != "http":
            raise ValueError(
                "Proxy test_url must use plain HTTP for this low-risk check."
            )

        if not parsed.hostname:
            raise ValueError(
                "Proxy test_url must contain a hostname."
            )

        # If the configured destination is a literal IP, do not permit
        # private/loopback/link-local destinations in this automated check.
        try:
            destination_ip = ipaddress.ip_address(
                parsed.hostname
            )
        except ValueError:
            destination_ip = None

        if destination_ip is not None:
            if (
                destination_ip.is_private
                or destination_ip.is_loopback
                or destination_ip.is_link_local
                or destination_ip.is_multicast
                or destination_ip.is_unspecified
            ):
                raise ValueError(
                    "Proxy test_url cannot target a private or special-use IP."
                )
