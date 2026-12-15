"""Portable, serializable representation of discovered web application inputs."""
from dataclasses import dataclass, field, asdict

@dataclass
class WebForm:
    url: str
    method: str
    parameters: dict[str, str] = field(default_factory=dict)
    candidate_tests: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        # Exclude actual input values: hidden fields may contain session or CSRF tokens.
        return {"url": self.url, "method": self.method,
                "parameters": list(self.parameters),
                "candidate_tests": list(self.candidate_tests)}

@dataclass
class AttackSurface:
    base_url: str
    pages: list[str] = field(default_factory=list)
    forms: list[WebForm] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    coverage: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"base_url": self.base_url, "pages": list(self.pages),
                "forms": [f.as_dict() for f in self.forms],
                "errors": list(self.errors), "coverage": dict(self.coverage)}
