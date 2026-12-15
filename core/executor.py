import shutil
import subprocess
from pathlib import Path

from core.parser import ParserFactory
from core.storage import Storage
from models.scan_result import ScanResult


class Executor:
    def __init__(self, registry):
        self.registry = registry

    def execute(self, command) -> ScanResult:
        tool = self.registry.get_tool(command.tool_name)

        if tool is None:
            raise ValueError(
                f"Tool is not registered: {command.tool_name}"
            )

        self._verify_executable(tool.executable)
        self._verify_arguments(command.arguments, tool.allowed_flags)

        final_command = [
            tool.executable,
            *command.arguments
        ]

        if command.output_file is not None:
            final_command.extend([
                "-oX",
                str(command.output_file)
            ])

        final_command.append(command.target)

        try:
            process = subprocess.run(
                final_command,
                capture_output=True,
                text=True,
                timeout=tool.timeout,
                shell=False,
                check=False
            )

            parsed_output = {}

            if (
                process.returncode == 0
                and command.output_file is not None
                and Path(command.output_file).exists()
            ):
                parser = ParserFactory.get_parser(tool.parser)
                parsed_output = parser.parse(command.output_file)

            parsed_file = None

            if command.output_file is not None:
                parsed_file = (
                    Path(command.output_file)
                    .parent
                    .parent
                    / "parsed"
                    / "nmap.json"
                )

                if parsed_output:
                    Storage.save_json(
                        parsed_output,
                        parsed_file
                    )

            return ScanResult(
                tool_name=tool.name,
                target=command.target,
                command=final_command,
                raw_output=process.stdout,
                parsed_output=parsed_output,
                success=process.returncode == 0,
                error=process.stderr.strip(),
                return_code=process.returncode,
                raw_output_file=command.output_file,
                parsed_output_file=parsed_file
            )

        except subprocess.TimeoutExpired:
            return ScanResult(
                tool_name=tool.name,
                target=command.target,
                command=final_command,
                raw_output="",
                parsed_output={},
                success=False,
                error=f"Execution timed out after {tool.timeout} seconds",
                return_code=None,
                raw_output_file=command.output_file
            )

        except OSError as error:
            return ScanResult(
                tool_name=tool.name,
                target=command.target,
                command=final_command,
                raw_output="",
                parsed_output={},
                success=False,
                error=str(error),
                return_code=None,
                raw_output_file=command.output_file
            )

    @staticmethod
    def _verify_executable(executable: str) -> None:
        if shutil.which(executable) is None:
            raise RuntimeError(
                f"Required executable is not installed: {executable}"
            )

    @staticmethod
    def _verify_arguments(
        arguments: list[str],
        allowed_flags: list[str]
    ) -> None:
        for argument in arguments:
            if argument.startswith("-"):
                if argument not in allowed_flags:
                    raise ValueError(
                        f"Unsupported or disallowed flag: {argument}"
                    )
