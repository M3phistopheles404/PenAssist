from pathlib import Path

import yaml

from models.tool import Tool


class ToolRegistry:
    def __init__(
        self,
        config_path: str = "config/tools.yaml"
    ):
        self.config_path = Path(config_path)
        self.tools = {}
        self.load_tools()

    def load_tools(self) -> None:
        if not self.config_path.exists():
            raise FileNotFoundError(
                f"Tool configuration not found: {self.config_path}"
            )

        with self.config_path.open(
            "r",
            encoding="utf-8"
        ) as file:
            data = yaml.safe_load(file) or {}

        configured_tools = data.get("tools", {})

        for tool_key, tool_data in configured_tools.items():
            self.tools[tool_key] = Tool(
                name=tool_data["name"],
                executable=tool_data["executable"],
                enabled=tool_data.get("enabled", True),
                description=tool_data.get("description", ""),
                allowed_phases=tool_data.get(
                    "allowed_phases",
                    []
                ),
                allowed_flags=tool_data.get(
                    "allowed_flags",
                    []
                ),
                flags_requiring_values=tool_data.get(
                    "flags_requiring_values",
                    []
                ),
                internally_managed_flags=tool_data.get(
                    "internally_managed_flags",
                    []
                ),
                blocked_flags=tool_data.get(
                    "blocked_flags",
                    []
                ),
                default_args=tool_data.get(
                    "default_args",
                    []
                ),
                timeout=tool_data.get("timeout", 180),
                risk=tool_data.get("risk", "UNKNOWN"),
                parser=tool_data.get("parser", "")
            )

    def get_tool(self, tool_name: str):
        return self.tools.get(tool_name)

    def is_tool_allowed(self, tool_name: str) -> bool:
        tool = self.get_tool(tool_name)

        return bool(tool and tool.enabled)

    def list_enabled_tools(self) -> list[str]:
        return [
            tool_name
            for tool_name, tool in self.tools.items()
            if tool.enabled
        ]
