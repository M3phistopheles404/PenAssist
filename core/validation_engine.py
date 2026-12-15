import ipaddress
import json
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import yaml

from core.proxy_validator import ProxyValidator
from core.web_target import WebTarget
from models.validation_result import (
    ValidationFinding,
    ValidationResult,
)


class ValidationEngine:
    """
    PenAssist v1.8 validation engine.

    Key behavior:
      - real web services -> technology-aware Nuclei
      - forward proxies -> dedicated low-risk ProxyValidator
      - SMB/SSH/FTP/HTTP -> explicitly allow-listed safe NSE checks
      - Nuclei results are deduplicated before AI/reporting
      - secrets are redacted before they are written to disk
      - completed checks with no reportable condition become NO_FINDING
      - severity and confidence describe the observed evidence, not
        assumed exploitability
    """

    HTTP_PORTS = {
        80, 443, 8000, 8008, 8080, 8081,
        8443, 8888, 3000, 3333, 5000, 9000,
    }

    HTTPS_PORTS = {
        443, 8443, 9443,
    }

    PROXY_PORTS = {
        3128,
    }

    SEVERITY_ORDER = {
        "unknown": 0,
        "info": 1,
        "low": 2,
        "medium": 3,
        "high": 4,
        "critical": 5,
    }

    CONFIDENCE_ORDER = {
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
    }

    STATUS_ORDER = {
        "ERROR": 1,
        "NO_FINDING": 2,
        "OBSERVED": 3,
        "MATCHED": 4,
    }

    SECRET_PATTERNS = [
        (
            re.compile(
                r"\bAIza[0-9A-Za-z_-]{30,}\b"
            ),
            "[REDACTED:GOOGLE_API_KEY]",
        ),
        (
            re.compile(
                r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
            ),
            "[REDACTED:AWS_ACCESS_KEY]",
        ),
        (
            re.compile(
                r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"
            ),
            "[REDACTED:GITHUB_TOKEN]",
        ),
        (
            re.compile(
                r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"
            ),
            "[REDACTED:SLACK_TOKEN]",
        ),
        (
            re.compile(
                r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
                r"\.[A-Za-z0-9_-]{8,}\b"
            ),
            "[REDACTED:JWT]",
        ),
        (
            re.compile(
                r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"
            ),
            "Bearer [REDACTED:TOKEN]",
        ),
        (
            re.compile(
                r"(?im)^(Authorization\s*:\s*).+$"
            ),
            r"\1[REDACTED:AUTHORIZATION]",
        ),
        (
            re.compile(
                r"(?im)^(Set-Cookie\s*:\s*).+$"
            ),
            r"\1[REDACTED:COOKIE]",
        ),
        (
            re.compile(
                r"(?im)^(Cookie\s*:\s*).+$"
            ),
            r"\1[REDACTED:COOKIE]",
        ),
        (
            re.compile(
                r"(?is)-----BEGIN(?: [A-Z]+)? PRIVATE KEY-----.*?"
                r"-----END(?: [A-Z]+)? PRIVATE KEY-----"
            ),
            "[REDACTED:PRIVATE_KEY]",
        ),
    ]

    CONTEXT_SECRET_PATTERN = re.compile(
        r"""(?ix)
        \b(
            api[_-]?key
            |access[_-]?key
            |secret
            |token
            |password
            |passwd
            |authorization
        )
        \s*[:=]\s*
        (["']?)
        ([A-Za-z0-9._~+/=-]{8,})
        \2
        """
    )

    def __init__(
        self,
        policy_path: str | Path = "config/validation_policy.yaml",
    ):
        self.policy_path = Path(
            policy_path
        )

        with self.policy_path.open(
            "r",
            encoding="utf-8",
        ) as file:
            self.policy = yaml.safe_load(
                file
            ) or {}

        self.nuclei_policy = (
            self.policy.get(
                "nuclei",
                {},
            )
            or {}
        )

        self.nse_policy = (
            self.policy.get(
                "nse",
                {},
            )
            or {}
        )

        self.proxy_policy = (
            self.policy.get(
                "proxy",
                {},
            )
            or {}
        )

        self.proxy_validator = ProxyValidator(
            self.proxy_policy
        )

    def validate(
        self,
        host: str,
        parsed_output: dict[str, Any],
        session_path: Path,
        web_target: WebTarget | None = None,
    ) -> ValidationResult:
        self._validate_host(
            host
        )

        result = ValidationResult()

        validation_dir = (
            Path(session_path)
            / "validation"
        )

        validation_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

        services = self._extract_services(
            parsed_output
        )

        if not services:
            result.errors.append(
                "No open services were available for validation."
            )
            return result

        self._run_proxy_checks(
            host=host,
            services=services,
            validation_dir=validation_dir,
            result=result,
        )

        if bool(
            self.nse_policy.get(
                "enabled",
                True,
            )
        ):
            self._run_nse_checks(
                host=host,
                services=services,
                validation_dir=validation_dir,
                result=result,
            )

        if bool(
            self.nuclei_policy.get(
                "enabled",
                True,
            )
        ):
            self._run_nuclei_checks(
                host=host,
                services=services,
                validation_dir=validation_dir,
                result=result,
                web_target=web_target,
            )

        self._save_normalized_result(
            validation_dir=validation_dir,
            host=host,
            result=result,
        )

        return result

    # ---------------------------------------------------------
    # Service routing
    # ---------------------------------------------------------

    def _validate_host(
        self,
        host: str,
    ) -> None:
        ip = ipaddress.ip_address(
            host
        )

        if not ip.is_private:
            raise ValueError(
                "ValidationEngine only accepts private lab IP addresses."
            )

        if (
            ip.is_loopback
            or ip.is_multicast
            or ip.is_unspecified
        ):
            raise ValueError(
                "ValidationEngine target address type is not allowed."
            )

    def _extract_services(
        self,
        parsed_output: dict[str, Any],
    ) -> list[dict[str, Any]]:
        services: list[dict[str, Any]] = []

        for host_record in (
            parsed_output.get(
                "hosts",
                [],
            )
            or []
        ):
            for port in (
                host_record.get(
                    "open_ports",
                    [],
                )
                or []
            ):
                services.append(
                    {
                        "port": self._to_int(
                            port.get(
                                "port"
                            )
                        ),
                        "protocol": str(
                            port.get(
                                "protocol",
                                "tcp",
                            )
                        ),
                        "state": str(
                            port.get(
                                "state",
                                "open",
                            )
                        ),
                        "service": str(
                            port.get(
                                "service",
                                "",
                            )
                            or ""
                        ),
                        "product": str(
                            port.get(
                                "product",
                                "",
                            )
                            or ""
                        ),
                        "version": str(
                            port.get(
                                "version",
                                "",
                            )
                            or ""
                        ),
                    }
                )

        return services

    def _service_family(
        self,
        service: dict[str, Any],
    ) -> str | None:
        port = service.get(
            "port"
        )

        service_name = str(
            service.get(
                "service",
                "",
            )
            or ""
        ).lower()

        product = str(
            service.get(
                "product",
                "",
            )
            or ""
        ).lower()

        text = (
            f"{service_name} {product}"
        )

        # Proxy classification must happen before generic HTTP.
        if (
            port in self.PROXY_PORTS
            or "squid" in text
            or "http-proxy" in service_name
            or "forward proxy" in text
        ):
            return "proxy"

        if (
            port in {139, 445}
            or "smb" in text
            or "netbios" in text
            or "samba" in text
        ):
            return "smb"

        if (
            port == 22
            or "ssh" in text
        ):
            return "ssh"

        if (
            port == 21
            or "ftp" in text
        ):
            return "ftp"

        if (
            port in self.HTTP_PORTS
            or service_name in {
                "http",
                "https",
                "ssl/http",
            }
            or product.startswith(
                "apache"
            )
            or "http server" in text
            or "web server" in text
        ):
            return "http"

        return None

    def _is_web_service(
        self,
        service: dict[str, Any],
    ) -> bool:
        return (
            self._service_family(
                service
            )
            == "http"
        )

    def _build_url(
        self,
        host: str,
        service: dict[str, Any],
    ) -> str:
        port = int(
            service["port"]
        )

        text = (
            f"{service.get('service', '')} "
            f"{service.get('product', '')}"
        ).lower()

        is_https = (
            port in self.HTTPS_PORTS
            or "https" in text
            or "ssl/http" in text
        )

        scheme = (
            "https"
            if is_https
            else "http"
        )

        default_port = (
            443
            if scheme == "https"
            else 80
        )

        if port == default_port:
            return (
                f"{scheme}://{host}"
            )

        return (
            f"{scheme}://{host}:{port}"
        )

    # ---------------------------------------------------------
    # Dedicated proxy validation
    # ---------------------------------------------------------

    def _run_proxy_checks(
        self,
        host: str,
        services: list[dict[str, Any]],
        validation_dir: Path,
        result: ValidationResult,
    ) -> None:
        for service in services:
            if (
                self._service_family(
                    service
                )
                != "proxy"
            ):
                continue

            result.proxy_checks += 1
            result.checks_run += 1

            try:
                findings, errors, raw_files = (
                    self.proxy_validator.validate(
                        host=host,
                        service=service,
                        validation_dir=validation_dir,
                        redact_text=self._redact_text,
                    )
                )
            except Exception as error:
                result.errors.append(
                    self._redact_text(
                        "Proxy validation could not complete: "
                        f"{type(error).__name__}: {error}"
                    )
                )
                continue

            for finding in findings:
                self._upsert_finding(
                    result,
                    finding,
                )

            for error in errors:
                result.errors.append(
                    self._redact_text(
                        str(error)
                    )
                )

            for raw_file in raw_files:
                if (
                    raw_file
                    not in result.raw_files
                ):
                    result.raw_files.append(
                        raw_file
                    )

    # ---------------------------------------------------------
    # Nuclei
    # ---------------------------------------------------------

    def _run_nuclei_checks(
        self,
        host: str,
        services: list[dict[str, Any]],
        validation_dir: Path,
        result: ValidationResult,
        web_target: WebTarget | None = None,
    ) -> None:
        nuclei = shutil.which(
            "nuclei"
        )

        if nuclei is None:
            result.errors.append(
                "Nuclei executable not found in PATH. "
                "NSE and proxy checks were still attempted."
            )
            return

        seen_urls: set[str] = set()

        process_timeout = int(
            self.nuclei_policy.get(
                "process_timeout_seconds",
                600,
            )
        )

        for service in services:
            if not self._is_web_service(
                service
            ):
                continue

            if service.get(
                "port"
            ) is None:
                continue

            url = self._build_url(host, service)
            if web_target is not None and host == web_target.host and int(service["port"]) == web_target.port:
                url = web_target.url

            if url in seen_urls:
                continue

            seen_urls.add(
                url
            )

            result.nuclei_targets += 1
            result.checks_run += 1

            output_file = (
                validation_dir
                / (
                    "nuclei_"
                    f"{host.replace(':', '_')}_"
                    f"{service['port']}.jsonl"
                )
            )

            command = self._build_nuclei_command(
                nuclei=nuclei,
                url=url,
            )

            before_count = len(
                [
                    finding
                    for finding in result.findings
                    if (
                        finding.source == "nuclei"
                        and finding.port == service.get("port")
                        and finding.status == "MATCHED"
                    )
                ]
            )

            completed_normally = False

            try:
                completed = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    timeout=process_timeout,
                    shell=False,
                )

                raw_output = (
                    completed.stdout
                    or ""
                )

                self._store_and_parse_nuclei_output(
                    raw_output=raw_output,
                    output_file=output_file,
                    host=host,
                    service=service,
                    result=result,
                )

                if (
                    completed.returncode
                    in {0, 1}
                ):
                    completed_normally = True
                else:
                    stderr = self._redact_text(
                        (
                            completed.stderr
                            or ""
                        ).strip()
                    )

                    result.errors.append(
                        "Nuclei failed for "
                        f"{url}: "
                        f"{stderr or 'unknown error'}"
                    )

            except subprocess.TimeoutExpired as error:
                partial_output = self._timeout_output_to_text(
                    getattr(
                        error,
                        "stdout",
                        None,
                    )
                )

                self._store_and_parse_nuclei_output(
                    raw_output=partial_output,
                    output_file=output_file,
                    host=host,
                    service=service,
                    result=result,
                )

                self._upsert_finding(
                    result,
                    ValidationFinding(
                        source="nuclei",
                        host=host,
                        port=service.get("port"),
                        protocol=str(
                            service.get(
                                "protocol",
                                "tcp",
                            )
                        ),
                        service=self._service_label(
                            service
                        ),
                        check_id="nuclei-automatic-scan",
                        name="Nuclei validation incomplete",
                        severity="info",
                        status="ERROR",
                        confidence="LOW",
                        evidence=[
                            (
                                "Nuclei reached the PenAssist process time "
                                f"limit after {process_timeout} seconds."
                            ),
                            (
                                "Any partial JSONL produced before timeout "
                                "was redacted, preserved and parsed."
                            ),
                        ],
                        tags=[
                            "nuclei",
                            "incomplete",
                        ],
                    ),
                )

                result.errors.append(
                    "Nuclei process time limit reached for "
                    f"{url} after {process_timeout}s. "
                    "Partial redacted output was preserved and parsed."
                )

            except Exception as error:
                result.errors.append(
                    self._redact_text(
                        "Nuclei validation failed for "
                        f"{url}: {type(error).__name__}: {error}"
                    )
                )

            after_count = len(
                [
                    finding
                    for finding in result.findings
                    if (
                        finding.source == "nuclei"
                        and finding.port == service.get("port")
                        and finding.status == "MATCHED"
                    )
                ]
            )

            if (
                completed_normally
                and after_count == before_count
            ):
                self._upsert_finding(
                    result,
                    ValidationFinding(
                        source="nuclei",
                        host=host,
                        port=service.get("port"),
                        protocol=str(
                            service.get(
                                "protocol",
                                "tcp",
                            )
                        ),
                        service=self._service_label(
                            service
                        ),
                        check_id="nuclei-automatic-scan",
                        name="No Nuclei template match",
                        severity="info",
                        status="NO_FINDING",
                        confidence="MEDIUM",
                        evidence=[
                            (
                                "Nuclei completed the configured "
                                "technology-aware validation without "
                                "returning a reportable template match."
                            ),
                            (
                                "NO_FINDING does not prove that the "
                                "application is free of vulnerabilities."
                            ),
                        ],
                        tags=[
                            "nuclei",
                            "negative-result",
                        ],
                    ),
                )

    def _build_nuclei_command(
        self,
        nuclei: str,
        url: str,
    ) -> list[str]:
        command = [
            nuclei,
            "-u",
            url,
            "-jsonl",
            "-silent",
            "-no-color",
            "-omit-raw",
        ]

        automatic_scan = bool(
            self.nuclei_policy.get(
                "automatic_scan",
                True,
            )
        )

        if automatic_scan:
            command.append(
                "-as"
            )
        else:
            tags = [
                str(value)
                for value in self.nuclei_policy.get(
                    "fallback_tags",
                    [],
                )
                or []
            ]

            if tags:
                command.extend(
                    [
                        "-tags",
                        ",".join(
                            tags
                        ),
                    ]
                )

        severities = [
            str(value)
            for value in self.nuclei_policy.get(
                "severities",
                [],
            )
            or []
        ]

        if severities:
            command.extend(
                [
                    "-severity",
                    ",".join(
                        severities
                    ),
                ]
            )

        exclude_tags = [
            str(value)
            for value in self.nuclei_policy.get(
                "exclude_tags",
                [],
            )
            or []
        ]

        if exclude_tags:
            command.extend(
                [
                    "-exclude-tags",
                    ",".join(
                        exclude_tags
                    ),
                ]
            )

        exclude_types = [
            str(value)
            for value in self.nuclei_policy.get(
                "exclude_types",
                [],
            )
            or []
        ]

        if exclude_types:
            command.extend(
                [
                    "-exclude-type",
                    ",".join(
                        exclude_types
                    ),
                ]
            )

        command.extend(
            [
                "-rate-limit",
                str(
                    int(
                        self.nuclei_policy.get(
                            "rate_limit",
                            10,
                        )
                    )
                ),
                "-concurrency",
                str(
                    int(
                        self.nuclei_policy.get(
                            "concurrency",
                            5,
                        )
                    )
                ),
                "-bulk-size",
                str(
                    int(
                        self.nuclei_policy.get(
                            "bulk_size",
                            1,
                        )
                    )
                ),
                "-timeout",
                str(
                    int(
                        self.nuclei_policy.get(
                            "request_timeout_seconds",
                            10,
                        )
                    )
                ),
                "-retries",
                str(
                    int(
                        self.nuclei_policy.get(
                            "retries",
                            1,
                        )
                    )
                ),
            ]
        )

        return command

    def _store_and_parse_nuclei_output(
        self,
        raw_output: str,
        output_file: Path,
        host: str,
        service: dict[str, Any],
        result: ValidationResult,
    ) -> None:
        sanitized_lines: list[str] = []

        for line in raw_output.splitlines():
            line = line.strip()

            if not line:
                continue

            try:
                item = json.loads(
                    line
                )
            except json.JSONDecodeError:
                # Never persist an unparsed raw line because it may
                # contain a discovered secret.
                sanitized_lines.append(
                    json.dumps(
                        {
                            "unparsed_output": self._redact_text(
                                line
                            )
                        },
                        ensure_ascii=False,
                    )
                )
                continue

            sanitized_item = self._redact_value(
                item
            )

            sanitized_lines.append(
                json.dumps(
                    sanitized_item,
                    ensure_ascii=False,
                )
            )

            finding = self._parse_nuclei_finding(
                item=sanitized_item,
                host=host,
                service=service,
            )

            if finding is not None:
                self._upsert_finding(
                    result,
                    finding,
                )

        output_file.write_text(
            (
                "\n".join(
                    sanitized_lines
                )
                + (
                    "\n"
                    if sanitized_lines
                    else ""
                )
            ),
            encoding="utf-8",
        )

        output_file_string = str(
            output_file
        )

        if (
            output_file_string
            not in result.raw_files
        ):
            result.raw_files.append(
                output_file_string
            )

    def _timeout_output_to_text(
        self,
        value: Any,
    ) -> str:
        if value is None:
            return ""

        if isinstance(
            value,
            bytes,
        ):
            return value.decode(
                "utf-8",
                errors="replace",
            )

        return str(
            value
        )

    def _parse_nuclei_finding(
        self,
        item: dict[str, Any],
        host: str,
        service: dict[str, Any],
    ) -> ValidationFinding | None:
        info = (
            item.get(
                "info"
            )
            or {}
        )

        template_id = str(
            item.get(
                "template-id",
                item.get(
                    "template_id",
                    "",
                ),
            )
            or ""
        )

        name = str(
            info.get(
                "name",
                template_id
                or "Nuclei finding",
            )
        )

        severity = self._normalize_severity(
            info.get(
                "severity",
                "info",
            )
        )

        tags = self._normalize_string_list(
            info.get(
                "tags",
                [],
            )
        )

        classification = (
            info.get(
                "classification",
                {},
            )
            or {}
        )

        cve_ids = self._normalize_string_list(
            classification.get(
                "cve-id"
            )
            or classification.get(
                "cve_id"
            )
            or []
        )

        references = self._normalize_string_list(
            info.get(
                "reference",
                [],
            )
        )

        extracted = self._normalize_string_list(
            item.get(
                "extracted-results",
                [],
            )
            or []
        )

        matcher_name = (
            str(
                item.get(
                    "matcher-name",
                    item.get(
                        "matcher_name",
                        "",
                    ),
                )
            )
            or None
        )

        evidence = [
            f"Nuclei template matched: {template_id or name}",
        ]

        if matcher_name:
            evidence.append(
                f"Matcher: {self._redact_text(matcher_name)}"
            )

        for value in extracted[:10]:
            evidence.append(
                self._redact_text(
                    value
                )
            )

        confidence = self._nuclei_confidence(
            severity=severity,
            tags=tags,
            cve_ids=cve_ids,
            extracted=extracted,
            template_id=template_id,
        )

        return ValidationFinding(
            source="nuclei",
            host=host,
            port=service.get(
                "port"
            ),
            protocol=str(
                service.get(
                    "protocol",
                    "tcp",
                )
            ),
            service=self._service_label(
                service
            ),
            check_id=template_id,
            name=name,
            severity=severity,
            status="MATCHED",
            confidence=confidence,
            evidence=evidence,
            cve_ids=cve_ids,
            tags=tags,
            matched_at=(
                self._redact_text(
                    str(
                        item.get(
                            "matched-at",
                            item.get(
                                "matched_at",
                                "",
                            ),
                        )
                    )
                )
                or None
            ),
            matcher_name=(
                self._redact_text(
                    matcher_name
                )
                if matcher_name
                else None
            ),
            reference=references,
        )

    def _nuclei_confidence(
        self,
        severity: str,
        tags: list[str],
        cve_ids: list[str],
        extracted: list[str],
        template_id: str,
    ) -> str:
        lower_tags = {
            value.lower()
            for value in tags
        }

        if (
            cve_ids
            or extracted
            or "exposure" in lower_tags
            or "token" in template_id.lower()
            or "key" in template_id.lower()
            or severity in {
                "medium",
                "high",
                "critical",
            }
        ):
            return "HIGH"

        return "MEDIUM"

    # ---------------------------------------------------------
    # Safe NSE
    # ---------------------------------------------------------

    def _run_nse_checks(
        self,
        host: str,
        services: list[dict[str, Any]],
        validation_dir: Path,
        result: ValidationResult,
    ) -> None:
        nmap = shutil.which(
            "nmap"
        )

        if nmap is None:
            result.errors.append(
                "Nmap executable not found; NSE checks skipped."
            )
            return

        script_map = (
            self.nse_policy.get(
                "service_scripts",
                {},
            )
            or {}
        )

        for service in services:
            family = self._service_family(
                service
            )

            if family is None:
                continue

            scripts = [
                str(value)
                for value in (
                    script_map.get(
                        family,
                        [],
                    )
                    or []
                )
            ]

            if not scripts:
                continue

            port = service.get(
                "port"
            )

            if port is None:
                continue

            result.nse_checks += len(
                scripts
            )

            result.checks_run += len(
                scripts
            )

            output_file = (
                validation_dir
                / (
                    "nse_"
                    f"{host.replace(':', '_')}_"
                    f"{port}.xml"
                )
            )

            command = [
                nmap,
                "-Pn",
                "-p",
                str(port),
                "--script",
                ",".join(
                    scripts
                ),
                "-oX",
                str(
                    output_file
                ),
                host,
            ]

            try:
                completed = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    timeout=int(
                        self.nse_policy.get(
                            "timeout_seconds",
                            45,
                        )
                    ),
                    shell=False,
                )

                if output_file.exists():
                    # Redact any token/key-like values that may have appeared
                    # in NSE output (for example HTTP headers) before keeping
                    # the XML as persistent validation evidence.
                    self._redact_text_file(
                        output_file
                    )

                    raw_file_string = str(
                        output_file
                    )

                    if (
                        raw_file_string
                        not in result.raw_files
                    ):
                        result.raw_files.append(
                            raw_file_string
                        )

                if completed.returncode != 0:
                    stderr = self._redact_text(
                        (
                            completed.stderr
                            or ""
                        ).strip()
                    )

                    result.errors.append(
                        "Safe NSE check failed for "
                        f"{host}:{port}: "
                        f"{stderr or 'unknown error'}"
                    )
                    continue

                observed_scripts = self._parse_nse_xml(
                    output_file=output_file,
                    host=host,
                    service=service,
                    result=result,
                )

                for script_id in scripts:
                    if (
                        script_id
                        in observed_scripts
                    ):
                        continue

                    self._upsert_finding(
                        result,
                        ValidationFinding(
                            source="nse",
                            host=host,
                            port=port,
                            protocol=str(
                                service.get(
                                    "protocol",
                                    "tcp",
                                )
                            ),
                            service=self._service_label(
                                service
                            ),
                            check_id=script_id,
                            name=(
                                f"{script_id}: no reportable result"
                            ),
                            severity="info",
                            status="NO_FINDING",
                            confidence="MEDIUM",
                            evidence=[
                                (
                                    "The NSE command completed, but this "
                                    "script returned no reportable script "
                                    "output for the service."
                                ),
                                (
                                    "NO_FINDING does not prove that the "
                                    "service is secure or that the condition "
                                    "can never occur."
                                ),
                            ],
                            tags=[
                                "nse",
                                "safe-allowlist",
                                "negative-result",
                            ],
                        ),
                    )

            except subprocess.TimeoutExpired:
                result.errors.append(
                    "Safe NSE checks timed out for "
                    f"{host}:{port}."
                )

            except Exception as error:
                result.errors.append(
                    self._redact_text(
                        "Safe NSE validation failed for "
                        f"{host}:{port}: "
                        f"{type(error).__name__}: {error}"
                    )
                )

    def _parse_nse_xml(
        self,
        output_file: Path,
        host: str,
        service: dict[str, Any],
        result: ValidationResult,
    ) -> set[str]:
        if not output_file.exists():
            return set()

        try:
            root = ET.parse(
                output_file
            ).getroot()
        except ET.ParseError as error:
            result.errors.append(
                f"Could not parse NSE XML {output_file}: {error}"
            )
            return set()

        port = service.get(
            "port"
        )

        scripts: list[ET.Element] = []

        for port_element in root.findall(
            ".//port"
        ):
            if self._to_int(
                port_element.attrib.get(
                    "portid"
                )
            ) == port:
                scripts.extend(
                    port_element.findall(
                        "script"
                    )
                )

        scripts.extend(
            root.findall(
                ".//hostscript/script"
            )
        )

        observed_ids: set[str] = set()

        for script in scripts:
            script_id = str(
                script.attrib.get(
                    "id",
                    "",
                )
            )

            if not script_id:
                continue

            output = self._redact_text(
                str(
                    script.attrib.get(
                        "output",
                        "",
                    )
                ).strip()
            )

            observed_ids.add(
                script_id
            )

            evidence = [
                self._redact_text(
                    line.strip()
                )
                for line in output.splitlines()
                if line.strip()
            ][:30]

            severity, confidence = (
                self._classify_nse_evidence(
                    script_id=script_id,
                    evidence=evidence,
                )
            )

            self._upsert_finding(
                result,
                ValidationFinding(
                    source="nse",
                    host=host,
                    port=port,
                    protocol=str(
                        service.get(
                            "protocol",
                            "tcp",
                        )
                    ),
                    service=self._service_label(
                        service
                    ),
                    check_id=script_id,
                    name=script_id,
                    severity=severity,
                    status="OBSERVED",
                    confidence=confidence,
                    evidence=evidence,
                    tags=[
                        "nse",
                        "safe-allowlist",
                    ],
                ),
            )

        return observed_ids

    def _classify_nse_evidence(
        self,
        script_id: str,
        evidence: list[str],
    ) -> tuple[str, str]:
        text = " ".join(
            evidence
        ).lower()

        if (
            script_id == "smb2-security-mode"
            and "not required" in text
        ):
            return (
                "medium",
                "HIGH",
            )

        if (
            script_id == "ftp-anon"
            and "anonymous ftp login allowed" in text
        ):
            return (
                "medium",
                "HIGH",
            )

        if (
            script_id == "http-headers"
            and (
                "authorization:" in text
                or "set-cookie:" in text
            )
        ):
            return (
                "info",
                "HIGH",
            )

        return (
            "info",
            "MEDIUM",
        )

    # ---------------------------------------------------------
    # Deduplication / normalization
    # ---------------------------------------------------------

    def _upsert_finding(
        self,
        result: ValidationResult,
        incoming: ValidationFinding,
    ) -> None:
        key = self._finding_key(
            incoming
        )

        for existing in result.findings:
            if (
                self._finding_key(
                    existing
                )
                != key
            ):
                continue

            existing.evidence = self._merge_unique(
                existing.evidence,
                incoming.evidence,
            )

            existing.cve_ids = self._merge_unique(
                existing.cve_ids,
                incoming.cve_ids,
            )

            existing.tags = self._merge_unique(
                existing.tags,
                incoming.tags,
            )

            existing.reference = self._merge_unique(
                existing.reference,
                incoming.reference,
            )

            if (
                incoming.matcher_name
                and incoming.matcher_name
                != existing.matcher_name
            ):
                existing.evidence = self._merge_unique(
                    existing.evidence,
                    [
                        (
                            "Additional matcher: "
                            f"{incoming.matcher_name}"
                        )
                    ],
                )

            if (
                incoming.matched_at
                and incoming.matched_at
                != existing.matched_at
            ):
                existing.evidence = self._merge_unique(
                    existing.evidence,
                    [
                        (
                            "Additional match location: "
                            f"{incoming.matched_at}"
                        )
                    ],
                )

            if (
                self.SEVERITY_ORDER.get(
                    incoming.severity,
                    0,
                )
                > self.SEVERITY_ORDER.get(
                    existing.severity,
                    0,
                )
            ):
                existing.severity = (
                    incoming.severity
                )

            if (
                self.CONFIDENCE_ORDER.get(
                    incoming.confidence,
                    0,
                )
                > self.CONFIDENCE_ORDER.get(
                    existing.confidence,
                    0,
                )
            ):
                existing.confidence = (
                    incoming.confidence
                )

            if (
                self.STATUS_ORDER.get(
                    incoming.status,
                    0,
                )
                > self.STATUS_ORDER.get(
                    existing.status,
                    0,
                )
            ):
                existing.status = (
                    incoming.status
                )

            if (
                not existing.matcher_name
                and incoming.matcher_name
            ):
                existing.matcher_name = (
                    incoming.matcher_name
                )

            return

        incoming.evidence = [
            self._redact_text(
                str(value)
            )
            for value in incoming.evidence
        ]

        incoming.reference = [
            self._redact_text(
                str(value)
            )
            for value in incoming.reference
        ]

        if incoming.matched_at:
            incoming.matched_at = (
                self._redact_text(
                    incoming.matched_at
                )
            )

        if incoming.matcher_name:
            incoming.matcher_name = (
                self._redact_text(
                    incoming.matcher_name
                )
            )

        result.findings.append(
            incoming
        )

    def _finding_key(
        self,
        finding: ValidationFinding,
    ) -> tuple[Any, ...]:
        # Nuclei duplicates are consolidated per service/template/name.
        # Different ports remain separate findings.
        return (
            finding.source,
            finding.host,
            finding.port,
            finding.check_id,
            finding.name,
        )

    def _merge_unique(
        self,
        first: list[str],
        second: list[str],
    ) -> list[str]:
        merged: list[str] = []
        seen: set[str] = set()

        for value in (
            list(first)
            + list(second)
        ):
            redacted = self._redact_text(
                str(value)
            )

            if (
                not redacted
                or redacted in seen
            ):
                continue

            seen.add(
                redacted
            )
            merged.append(
                redacted
            )

        return merged

    def _normalize_severity(
        self,
        value: Any,
    ) -> str:
        normalized = str(
            value
            or "info"
        ).lower()

        if normalized not in {
            "info",
            "low",
            "medium",
            "high",
            "critical",
        }:
            return "info"

        return normalized

    def _normalize_string_list(
        self,
        value: Any,
    ) -> list[str]:
        if value is None:
            return []

        if isinstance(
            value,
            str,
        ):
            values = [
                item.strip()
                for item in value.split(
                    ","
                )
                if item.strip()
            ]
        elif isinstance(
            value,
            (
                list,
                tuple,
                set,
            ),
        ):
            values = [
                str(item)
                for item in value
                if str(item).strip()
            ]
        else:
            values = [
                str(
                    value
                )
            ]

        return [
            self._redact_text(
                item
            )
            for item in values
        ]

    def _service_label(
        self,
        service: dict[str, Any],
    ) -> str:
        return str(
            service.get(
                "product",
                "",
            )
            or service.get(
                "service",
                "",
            )
            or "unknown"
        )

    # ---------------------------------------------------------
    # Secret redaction
    # ---------------------------------------------------------

    def _redact_value(
        self,
        value: Any,
    ) -> Any:
        if isinstance(
            value,
            str,
        ):
            return self._redact_text(
                value
            )

        if isinstance(
            value,
            list,
        ):
            return [
                self._redact_value(
                    item
                )
                for item in value
            ]

        if isinstance(
            value,
            tuple,
        ):
            return [
                self._redact_value(
                    item
                )
                for item in value
            ]

        if isinstance(
            value,
            dict,
        ):
            return {
                key: self._redact_value(
                    item
                )
                for key, item in value.items()
            }

        return value

    def _redact_text(
        self,
        text: Any,
    ) -> str:
        value = str(
            text
            if text is not None
            else ""
        )

        for pattern, replacement in self.SECRET_PATTERNS:
            value = pattern.sub(
                replacement,
                value,
            )

        def replace_context_secret(
            match: re.Match,
        ) -> str:
            label = match.group(
                1
            )

            return (
                f"{label}="
                "[REDACTED:SECRET]"
            )

        value = self.CONTEXT_SECRET_PATTERN.sub(
            replace_context_secret,
            value,
        )

        return value

    def _redact_text_file(
        self,
        path: Path,
    ) -> None:
        try:
            content = path.read_text(
                encoding="utf-8",
                errors="replace",
            )
        except Exception:
            return

        path.write_text(
            self._redact_text(
                content
            ),
            encoding="utf-8",
        )

    # ---------------------------------------------------------
    # Persistence
    # ---------------------------------------------------------

    def _save_normalized_result(
        self,
        validation_dir: Path,
        host: str,
        result: ValidationResult,
    ) -> None:
        path = (
            validation_dir
            / (
                "validated_findings_"
                f"{host.replace(':', '_')}.json"
            )
        )

        payload = {
            "host": host,
            "checks_run": result.checks_run,
            "nuclei_targets": result.nuclei_targets,
            "nse_checks": result.nse_checks,
            "proxy_checks": result.proxy_checks,
            "errors": [
                self._redact_text(
                    error
                )
                for error in result.errors
            ],
            "raw_files": result.raw_files,
            "findings": [
                {
                    "source": finding.source,
                    "host": finding.host,
                    "port": finding.port,
                    "protocol": finding.protocol,
                    "service": finding.service,
                    "check_id": finding.check_id,
                    "name": finding.name,
                    "severity": finding.severity,
                    "status": finding.status,
                    "confidence": finding.confidence,
                    "evidence": finding.evidence,
                    "cve_ids": finding.cve_ids,
                    "tags": finding.tags,
                    "matched_at": finding.matched_at,
                    "matcher_name": finding.matcher_name,
                    "reference": finding.reference,
                }
                for finding in result.findings
            ],
        }

        path.write_text(
            json.dumps(
                self._redact_value(
                    payload
                ),
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )

        path_string = str(
            path
        )

        if (
            path_string
            not in result.raw_files
        ):
            result.raw_files.append(
                path_string
            )

    def _to_int(
        self,
        value: Any,
    ) -> int | None:
        try:
            return int(
                value
            )
        except (
            TypeError,
            ValueError,
        ):
            return None
