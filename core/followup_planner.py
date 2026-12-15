import ipaddress
import shutil
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from core.web_target import WebTarget

import yaml

from models.followup_result import (
    FollowupAction,
    FollowupOption,
)


class FollowupPlanner:
    """
    Deterministic follow-up action planner.

    AI output is used only to identify the user-selected hypothesis.
    The executable command itself is built locally from fixed templates.
    """

    HTTP_PORTS = {
        80, 443, 8000, 8008, 8080, 8081,
        8443, 8888, 3000, 3333, 5000, 9000,
    }

    HTTPS_PORTS = {
        443, 8443, 9443,
    }

    def __init__(
        self,
        policy_path: str | Path = "config/followup_policy.yaml",
    ):
        self.policy_path = Path(policy_path)

        with self.policy_path.open(
            "r",
            encoding="utf-8",
        ) as file:
            self.policy = yaml.safe_load(file) or {}

        self.actions = (
            self.policy.get("actions", {})
            or {}
        )
        self.web_target: WebTarget | None = None

    def options_for(
        self,
        hypothesis: Any,
        parsed_output: dict[str, Any],
    ) -> list[FollowupOption]:
        port = int(
            getattr(
                hypothesis,
                "port",
                0,
            )
        )

        service = self._service_for_port(
            parsed_output,
            port,
        )

        if service is None:
            return []

        family = self._service_family(
            service
        )

        action_ids = {
            "http": [
                "http_headers",
                "http_snapshot",
                "web_fingerprint",
            ],
            "ssh": [
                "ssh_audit",
            ],
            "smb": [
                "smb_guest_shares",
            ],
            "proxy": [
                "proxy_access_recheck",
            ],
        }.get(
            family,
            [],
        )

        options: list[FollowupOption] = []

        for action_id in action_ids:
            config = (
                self.actions.get(
                    action_id,
                    {},
                )
                or {}
            )

            if not bool(
                config.get(
                    "enabled",
                    False,
                )
            ):
                continue

            tool_name = str(
                config.get(
                    "tool",
                    "",
                )
            )

            available = (
                shutil.which(
                    tool_name
                )
                is not None
            )

            note = (
                ""
                if available
                else f"{tool_name} is not installed or not in PATH"
            )

            options.append(
                FollowupOption(
                    action_id=action_id,
                    label=str(
                        config.get(
                            "label",
                            action_id,
                        )
                    ),
                    description=str(
                        config.get(
                            "description",
                            "",
                        )
                    ),
                    tool_name=tool_name,
                    risk_score=int(
                        config.get(
                            "risk_score",
                            0,
                        )
                    ),
                    available=available,
                    availability_note=note,
                )
            )

        return options

    def build_action(
        self,
        action_id: str,
        hypothesis: Any,
        parsed_output: dict[str, Any],
        hypothesis_index: int,
    ) -> FollowupAction:
        config = (
            self.actions.get(
                action_id,
                {},
            )
            or {}
        )

        if not config:
            raise ValueError(
                f"Unknown follow-up action: {action_id}"
            )

        if not bool(
            config.get(
                "enabled",
                False,
            )
        ):
            raise ValueError(
                f"Follow-up action is disabled: {action_id}"
            )

        port = int(
            getattr(
                hypothesis,
                "port",
                0,
            )
        )

        service = self._service_for_port(
            parsed_output,
            port,
        )

        if service is None:
            raise ValueError(
                "Selected hypothesis port is not present in "
                "the parsed reconnaissance output."
            )

        host = self._extract_host(
            parsed_output
        )

        self._validate_private_host(
            host
        )

        family = self._service_family(
            service
        )

        allowed_for_family = {
            "http": {
                "http_headers",
                "http_snapshot",
                "web_fingerprint",
            },
            "ssh": {
                "ssh_audit",
            },
            "smb": {
                "smb_guest_shares",
            },
            "proxy": {
                "proxy_access_recheck",
            },
        }.get(
            family,
            set(),
        )

        if action_id not in allowed_for_family:
            raise ValueError(
                f"Action {action_id} is not allowed for service family {family}."
            )

        arguments = self.expected_arguments(
            action_id=action_id,
            target=host,
            port=port,
            service=service,
        )

        return FollowupAction(
            action_id=action_id,
            label=str(
                config.get(
                    "label",
                    action_id,
                )
            ),
            tool_name=str(
                config.get(
                    "tool",
                    "",
                )
            ),
            target=host,
            port=port,
            service=self._service_label(
                service
            ),
            purpose=str(
                config.get(
                    "description",
                    "",
                )
            ),
            arguments=arguments,
            timeout_seconds=int(
                config.get(
                    "timeout_seconds",
                    30,
                )
            ),
            risk_score=int(
                config.get(
                    "risk_score",
                    0,
                )
            ),
            hypothesis_index=hypothesis_index,
            hypothesis_title=str(
                getattr(
                    hypothesis,
                    "title",
                    "",
                )
            ),
        )

    def expected_arguments(
        self,
        action_id: str,
        target: str,
        port: int,
        service: dict[str, Any],
    ) -> list[str]:
        if action_id == "http_headers":
            return [
                "--head",
                "--silent",
                "--show-error",
                "--max-time",
                "15",
                self._build_url(
                    target,
                    service,
                ),
            ]

        if action_id == "http_snapshot":
            max_bytes = int(
                (
                    self.actions.get(
                        action_id,
                        {},
                    )
                    or {}
                ).get(
                    "max_bytes",
                    262144,
                )
            )

            return [
                "--silent",
                "--show-error",
                "--max-time",
                "15",
                "--max-filesize",
                str(max_bytes),
                self._build_url(
                    target,
                    service,
                ),
            ]

        if action_id == "web_fingerprint":
            return [
                "--no-errors",
                "--color=never",
                "--aggression",
                "1",
                "--max-threads",
                "1",
                "--open-timeout",
                "10",
                "--read-timeout",
                "10",
                "--follow-redirect=never",
                self._build_url(
                    target,
                    service,
                ),
            ]

        if action_id == "ssh_audit":
            return [
                "-j",
                "-t",
                "5",
                "-p",
                str(port),
                target,
            ]

        if action_id == "smb_guest_shares":
            return [
                "-L",
                target,
                "-N",
                "-p",
                str(port),
                "-g",
            ]

        if action_id == "proxy_access_recheck":
            test_url = str(
                (
                    self.actions.get(
                        action_id,
                        {},
                    )
                    or {}
                ).get(
                    "test_url",
                    "http://example.com/",
                )
            ).strip()

            self._validate_proxy_test_url(
                test_url
            )

            return [
                "--proxy",
                f"http://{target}:{port}",
                "--head",
                "--silent",
                "--show-error",
                "--output",
                "/dev/null",
                "--write-out",
                "%{http_code}",
                "--max-time",
                "15",
                test_url,
            ]

        raise ValueError(
            f"No deterministic builder exists for action: {action_id}"
        )

    def _extract_host(
        self,
        parsed_output: dict[str, Any],
    ) -> str:
        for host_record in (
            parsed_output.get(
                "hosts",
                [],
            )
            or []
        ):
            for address in (
                host_record.get(
                    "addresses",
                    [],
                )
                or []
            ):
                if not isinstance(
                    address,
                    dict,
                ):
                    continue

                if str(
                    address.get(
                        "type",
                        "",
                    )
                ).lower() not in {
                    "ipv4",
                    "ipv6",
                }:
                    continue

                value = address.get(
                    "address"
                )

                if value:
                    return str(
                        value
                    )

        raise ValueError(
            "No target IP address was available in parsed reconnaissance output."
        )

    def _service_for_port(
        self,
        parsed_output: dict[str, Any],
        port: int,
    ) -> dict[str, Any] | None:
        for host_record in (
            parsed_output.get(
                "hosts",
                [],
            )
            or []
        ):
            for service in (
                host_record.get(
                    "open_ports",
                    [],
                )
                or []
            ):
                try:
                    service_port = int(
                        service.get(
                            "port"
                        )
                    )
                except (
                    TypeError,
                    ValueError,
                ):
                    continue

                if service_port == port:
                    return dict(
                        service
                    )

        return None

    def _service_family(
        self,
        service: dict[str, Any],
    ) -> str | None:
        port = int(
            service.get(
                "port",
                0,
            )
            or 0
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

        if (
            port == 3128
            or "squid" in text
            or "http-proxy" in service_name
            or "forward proxy" in text
        ):
            return "proxy"

        if (
            port in {139, 445}
            or "samba" in text
            or "smb" in text
            or "netbios" in text
        ):
            return "smb"

        if (
            port == 22
            or "ssh" in text
        ):
            return "ssh"

        if (
            port in self.HTTP_PORTS
            or service_name in {
                "http",
                "https",
                "ssl/http",
            }
            or "http" in text
            or "apache" in text
        ):
            return "http"

        return None

    def _build_url(
        self,
        target: str,
        service: dict[str, Any],
    ) -> str:
        if self.web_target is not None and target == self.web_target.host and int(service.get("port", 0)) == self.web_target.port:
            return self.web_target.url
        port = int(
            service.get(
                "port",
                0,
            )
        )

        text = (
            f"{service.get('service', '')} "
            f"{service.get('product', '')}"
        ).lower()

        scheme = (
            "https"
            if (
                port in self.HTTPS_PORTS
                or "https" in text
                or "ssl/http" in text
            )
            else "http"
        )

        default_port = (
            443
            if scheme == "https"
            else 80
        )

        if port == default_port:
            return (
                f"{scheme}://{target}/"
            )

        return (
            f"{scheme}://{target}:{port}/"
        )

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

    def _validate_private_host(
        self,
        host: str,
    ) -> None:
        ip = ipaddress.ip_address(
            host
        )

        if (
            not ip.is_private
            or ip.is_loopback
            or ip.is_multicast
            or ip.is_unspecified
        ):
            raise ValueError(
                "Follow-up execution only accepts private lab IP targets."
            )

    def _validate_proxy_test_url(
        self,
        value: str,
    ) -> None:
        parsed = urlparse(
            value
        )

        if (
            parsed.scheme != "http"
            or not parsed.hostname
        ):
            raise ValueError(
                "Proxy follow-up test URL must be a plain HTTP URL."
            )

        try:
            destination = ipaddress.ip_address(
                parsed.hostname
            )
        except ValueError:
            destination = None

        if (
            destination is not None
            and (
                destination.is_private
                or destination.is_loopback
                or destination.is_link_local
                or destination.is_multicast
                or destination.is_unspecified
            )
        ):
            raise ValueError(
                "Proxy follow-up test URL cannot target a private "
                "or special-use literal IP."
            )
