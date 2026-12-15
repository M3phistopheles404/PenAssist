from dataclasses import dataclass, field


@dataclass
class ValidationFinding:
    source: str
    host: str
    port: int | None
    protocol: str
    service: str
    check_id: str
    name: str
    severity: str
    status: str
    confidence: str
    evidence: list[str] = field(default_factory=list)
    cve_ids: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    matched_at: str | None = None
    matcher_name: str | None = None
    reference: list[str] = field(default_factory=list)


@dataclass
class ValidationResult:
    findings: list[ValidationFinding] = field(default_factory=list)
    checks_run: int = 0
    nuclei_targets: int = 0
    nse_checks: int = 0
    proxy_checks: int = 0
    errors: list[str] = field(default_factory=list)
    raw_files: list[str] = field(default_factory=list)

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    @property
    def nuclei_findings(self) -> list[ValidationFinding]:
        return [
            finding
            for finding in self.findings
            if finding.source == "nuclei"
        ]

    @property
    def nse_findings(self) -> list[ValidationFinding]:
        return [
            finding
            for finding in self.findings
            if finding.source == "nse"
        ]

    @property
    def proxy_findings(self) -> list[ValidationFinding]:
        return [
            finding
            for finding in self.findings
            if finding.source == "proxy"
        ]

    @property
    def matched_findings(self) -> list[ValidationFinding]:
        return [
            finding
            for finding in self.findings
            if finding.status == "MATCHED"
        ]

    @property
    def observations(self) -> list[ValidationFinding]:
        return [
            finding
            for finding in self.findings
            if finding.status == "OBSERVED"
        ]

    @property
    def no_findings(self) -> list[ValidationFinding]:
        return [
            finding
            for finding in self.findings
            if finding.status == "NO_FINDING"
        ]

    @property
    def validation_errors(self) -> list[ValidationFinding]:
        return [
            finding
            for finding in self.findings
            if finding.status == "ERROR"
        ]
