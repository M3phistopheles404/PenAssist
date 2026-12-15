import ipaddress
import re
import json
from urllib.parse import urljoin, urlsplit
import sys
import os
import getpass
import yaml
from pathlib import Path
from typing import Any

from core.ai_reasoner import AIReasoner
from core.executor import Executor
from core.followup_executor import FollowupExecutor
from core.metasploit_integration import MetasploitIntegration
from core.metasploit_research_visibility import expand_metasploit_research, show_metasploit_research, review_metasploit_research
from core.metasploit_option_registry import create_metasploit_options, present_metasploit_options, review_metasploit_exploit_feasibility
from core.metasploit_exploit_workflow import MetasploitExploitWorkflow
from core.metasploit_supervised_execution import MetasploitSupervisedExecution
from core.followup_planner import FollowupPlanner
from core.followup_risk_analyzer import FollowupRiskAnalyzer
from core.followup_verifier import FollowupVerifier
from core.registry import ToolRegistry
from core.report_generator import ReportGenerator
from core.risk_analyzer import RiskAnalyzer
from core.session_manager import SessionManager
from core.verifier import CommandVerifier
from core.validation_engine import ValidationEngine
from core.web_target import WebTarget
from core.web_discovery import WebDiscovery, merge_discovery
from core.web_attack_menu import interactive_web_attacks
from core.evidence_replanner import EvidenceReplanner
from core.dvwa_lab_suite import interactive_dvwa_lab_suite
from core.dvwa_exploit_catalog import build_exploit_catalog
from core.dvwa_adaptive_exploits import (
    ACTIONS as DVWA_ACTIONS, AdaptiveDvwaAdapter,
    interactive_adaptive_dvwa, interactive_all_dvwa_levels,
)
from core.assessment_action_menu import AssessmentAction, run_assessment_action_menu
from core.closed_loop_assessment import ClosedLoopAssessment
from core.exploitation_catalog import (
    build_general_catalog, present_general_catalog,
    interactive_general_verification, interactive_module_review, public_catalog, save_catalog,
)
from core.layman_explanations import finding_explanation, action_explanation

from core.terminal_ui import terminal
# Local display adapter; ordinary input() and execution logic remain unchanged.
print = terminal.line

from models.command import Command
from models.validation_result import ValidationResult


def validate_target(target: str) -> str:
    target = target.strip()

    if not target:
        raise ValueError("Target cannot be empty.")

    try:
        if "/" in target:
            network = ipaddress.ip_network(target, strict=False)

            if not network.is_private:
                raise ValueError("Only private lab networks are allowed.")

            if network.network_address.is_loopback:
                raise ValueError("Loopback networks are not allowed.")

            if network.network_address.is_multicast:
                raise ValueError("Multicast networks are not allowed.")

            if network.num_addresses > 4096:
                raise ValueError(
                    "Network is too large for this prototype. "
                    "Use /20 or a smaller address range."
                )

            return str(network)

        ip = ipaddress.ip_address(target)

        if not ip.is_private:
            raise ValueError("Only private lab IP addresses are allowed.")

        if ip.is_loopback or ip.is_multicast or ip.is_unspecified:
            raise ValueError("Target address type is not allowed.")

        return str(ip)

    except ValueError as error:
        raise ValueError(f"Invalid target: {error}") from error


def is_network_target(target: str) -> bool:
    return "/" in target


def format_score(score: int) -> str:
    return f"+{score}" if score > 0 else str(score)


def display_verification_issues(verification_result: Any) -> None:
    for issue in getattr(verification_result, "issues", []) or []:
        print(
            f"- [{getattr(issue, 'severity', 'UNKNOWN')}] "
            f"{getattr(issue, 'rule_id', 'UNKNOWN')} | "
            f"{getattr(issue, 'stage', 'verification')}: "
            f"{getattr(issue, 'message', '')}"
        )


def display_risk_result(risk_result: Any) -> None:
    terminal.fields({
        'Risk': str(getattr(risk_result, 'level', 'UNKNOWN')).upper(),
        'Decision': getattr(risk_result, 'decision', 'unknown'),
        'Score': getattr(risk_result, 'score', 0),
    })
    if terminal.verbose:
        for factor in getattr(risk_result, 'factors', []) or []:
            print(f"  {format_score(getattr(factor, 'score', 0))} | {getattr(factor, 'description', '')}")


def request_user_approval(
    prompt: str = "Do you authorize this command? [yes/no]: ",
) -> bool:
    return input(prompt).strip().lower() in {"yes", "y"}


def build_command_preview(
    executable: str,
    arguments: list[str],
    output_file: Path,
    target: str,
) -> list[str]:
    return [
        executable,
        *arguments,
        "-oX",
        str(output_file),
        target,
    ]


def safely_update_session_status(
    session_manager: Any,
    session: Any,
    status: str,
) -> None:
    if session_manager is None or session is None:
        return

    try:
        session_manager.update_status(session, status)
    except Exception as status_error:
        print(f"[!] Could not update session status: {status_error}")


def extract_live_hosts(parsed_output: dict[str, Any]) -> list[str]:
    live_hosts: list[str] = []

    for host in parsed_output.get("hosts", []) or []:
        if str(host.get("status", "unknown")).lower() != "up":
            continue

        for address in host.get("addresses", []) or []:
            if not isinstance(address, dict):
                continue

            address_type = str(address.get("type", "")).lower()
            value = address.get("address")

            if value and address_type in {"ipv4", "ipv6"}:
                value = str(value)

                if value not in live_hosts:
                    live_hosts.append(value)

                break

    return live_hosts


def display_scan_results(target: str, result: Any) -> None:
    if not getattr(result, 'success', False):
        print('[!] Scan failed: ' + str(getattr(result, 'error', 'unknown error')))
        return
    hosts = (getattr(result, 'parsed_output', {}) or {}).get('hosts') or []
    if not hosts:
        print('[!] No host records were parsed.')
        return
    terminal.services(target, hosts)


def display_validation_results(validation_result: ValidationResult) -> None:
    terminal.validation(validation_result, finding_explanation)


def display_ai_result(ai_result: Any) -> None:
    terminal.ai_assessment(ai_result)


def display_followup_verification(
    verification_result: Any,
) -> None:
    for issue in getattr(
        verification_result,
        "issues",
        [],
    ) or []:
        print(
            f"    - [{getattr(issue, 'severity', 'UNKNOWN')}] "
            f"{getattr(issue, 'rule_id', 'UNKNOWN')}: "
            f"{getattr(issue, 'message', '')}"
        )


def display_followup_risk(
    risk_result: Any,
) -> None:
    print(
        f"[+] Follow-up risk score: "
        f"{getattr(risk_result, 'score', 0)}"
    )
    print(
        f"[+] Follow-up risk level: "
        f"{getattr(risk_result, 'level', 'UNKNOWN')}"
    )
    print(
        f"[+] Follow-up decision: "
        f"{getattr(risk_result, 'decision', 'unknown')}"
    )

    for factor in getattr(
        risk_result,
        "factors",
        [],
    ) or []:
        print(
            f"    - {format_score(getattr(factor, 'score', 0))} | "
            f"{getattr(factor, 'description', '')}"
        )


def _menu_choice(
    prompt: str,
    maximum: int,
) -> int:
    while True:
        value = input(
            prompt
        ).strip()

        if value.lower() in {
            "",
            "0",
            "skip",
            "s",
            "no",
            "n",
        }:
            return 0

        try:
            choice = int(
                value
            )
        except ValueError:
            print(
                f"[!] Enter a number from 0 to {maximum}."
            )
            continue

        if 0 <= choice <= maximum:
            return choice

        print(
            f"[!] Enter a number from 0 to {maximum}."
        )


def run_controlled_followup(
    ai_result: Any,
    parsed_output: dict[str, Any],
    session_path: Path,
    followup_planner: FollowupPlanner,
    followup_verifier: FollowupVerifier,
    followup_risk_analyzer: FollowupRiskAnalyzer,
    followup_executor: FollowupExecutor,
    session_manager: SessionManager,
    session: Any,
    excluded: set[tuple[int | None, str | None]] | None = None,
) -> dict[str, Any] | None:
    """
    Run one human-selected, locally constructed follow-up for a single loop iteration.

    The AI never supplies executable arguments. The user chooses a hypothesis,
    then chooses one action from the deterministic local allow-list.
    """
    hypotheses = list(
        getattr(
            ai_result,
            "attack_hypotheses",
            [],
        )
        or []
    )

    if not hypotheses:
        print(
            "\n[6/7] Controlled follow-up: "
            "no AI hypotheses are available."
        )
        return None

    candidates: list[
        tuple[
            int,
            Any,
            list[Any],
        ]
    ] = []

    for index, hypothesis in enumerate(
        hypotheses,
        start=1,
    ):
        options = followup_planner.options_for(
            hypothesis=hypothesis,
            parsed_output=parsed_output,
        )
        if excluded:
            options = [o for o in options if (index, o.action_id) not in excluded]

        if options:
            candidates.append(
                (
                    index,
                    hypothesis,
                    options,
                )
            )

    print(
        "\n[6/7] Controlled follow-up execution"
    )

    if not candidates:
        print(
            "[+] None of the hypotheses map to an "
            "allow-listed executable follow-up."
        )
        return None

    print(
        "\nChoose one hypothesis to validate further "
        "(0 = skip):"
    )

    for menu_index, (
        hypothesis_index,
        hypothesis,
        options,
    ) in enumerate(
        candidates,
        start=1,
    ):
        available_count = sum(
            1
            for option in options
            if option.available
        )

        print(
            f"  [{menu_index}] Hypothesis #{hypothesis_index}: "
            f"{hypothesis.title} "
            f"(port {hypothesis.port}, "
            f"{available_count}/{len(options)} tools available)"
        )

    selected_hypothesis_menu = _menu_choice(
        "Select hypothesis [0=skip]: ",
        len(
            candidates
        ),
    )

    if selected_hypothesis_menu == 0:
        print(
            "[+] Controlled follow-up skipped by user."
        )
        return {
            "status": "skipped",
            "reason": "user_skipped",
        }

    (
        hypothesis_index,
        hypothesis,
        options,
    ) = candidates[
        selected_hypothesis_menu
        - 1
    ]

    print(
        f"\nSelected hypothesis: "
        f"{hypothesis.title}"
    )

    print(
        "\nAllow-listed follow-up actions "
        "(0 = skip):"
    )

    for option_index, option in enumerate(
        options,
        start=1,
    ):
        availability = (
            "available"
            if option.available
            else (
                "UNAVAILABLE: "
                f"{option.availability_note}"
            )
        )

        print(
            f"  [{option_index}] {option.label} | "
            f"tool={option.tool_name} | "
            f"base-risk={option.risk_score} | "
            f"{availability}"
        )
        print(
            f"      {option.description}"
        )

    selected_action_menu = _menu_choice(
        "Select action [0=skip]: ",
        len(
            options
        ),
    )

    if selected_action_menu == 0:
        print(
            "[+] Controlled follow-up skipped by user."
        )
        return {
            "status": "skipped",
            "reason": "user_skipped",
            "hypothesis_index": hypothesis_index,
            "hypothesis_title": hypothesis.title,
        }

    option = options[
        selected_action_menu
        - 1
    ]

    if not option.available:
        print(
            "[!] Selected tool is not installed. "
            "Follow-up was not executed."
        )

        return {
            "status": "rejected",
            "reason": "tool_unavailable",
            "hypothesis_index": hypothesis_index,
            "hypothesis_title": hypothesis.title,
            "action_id": option.action_id,
            "tool": option.tool_name,
        }

    try:
        action = followup_planner.build_action(
            action_id=option.action_id,
            hypothesis=hypothesis,
            parsed_output=parsed_output,
            hypothesis_index=hypothesis_index,
        )
    except Exception as error:
        print(
            "[!] Could not construct deterministic "
            f"follow-up: {error}"
        )

        return {
            "status": "rejected",
            "reason": "construction_failed",
            "error": str(
                error
            ),
        }

    print(
        "\nDeterministic follow-up command:"
    )
    print(
        " ".join(
            action.command_preview
        )
    )

    verification_result = (
        followup_verifier.verify(
            action=action,
            parsed_output=parsed_output,
        )
    )

    if not verification_result.approved:
        print(
            "[!] Follow-up verification failed."
        )
        display_followup_verification(
            verification_result
        )

        return {
            "status": "rejected",
            "reason": "verification_failed",
            "hypothesis_index": hypothesis_index,
            "hypothesis_title": hypothesis.title,
            "action": action,
            "command_preview": action.command_preview,
            "verification_result": verification_result,
        }

    print(
        "[+] Follow-up command passed deterministic verification."
    )

    risk_result = followup_risk_analyzer.analyze(
        action
    )

    display_followup_risk(
        risk_result
    )

    if risk_result.should_block:
        print(
            "[!] Follow-up blocked by risk policy."
        )

        return {
            "status": "blocked",
            "reason": "risk_policy",
            "hypothesis_index": hypothesis_index,
            "hypothesis_title": hypothesis.title,
            "action": action,
            "command_preview": action.command_preview,
            "verification_result": verification_result,
            "risk_result": risk_result,
        }

    if risk_result.requires_approval:
        print(
            "[!] This follow-up requires explicit approval."
        )

        if not request_user_approval(
            "Execute this controlled follow-up? [yes/no]: "
        ):
            print(
                "[!] User denied follow-up execution."
            )

            return {
                "status": "denied",
                "reason": "user_denied",
                "hypothesis_index": hypothesis_index,
                "hypothesis_title": hypothesis.title,
                "action": action,
                "command_preview": action.command_preview,
                "verification_result": verification_result,
                "risk_result": risk_result,
            }

        print(
            "[+] User approval recorded."
        )

    elif risk_result.can_auto_execute:
        print(
            "[+] Low-risk follow-up approved after user selection."
        )

    else:
        print(
            "[!] Unknown follow-up risk decision. Blocking."
        )

        return {
            "status": "blocked",
            "reason": "unknown_risk_decision",
            "action": action,
        }

    try:
        session_manager.add_command(
            session,
            action.command_preview,
        )
    except Exception as error:
        print(
            "[!] Could not add follow-up command "
            f"to session history: {error}"
        )

    print(
        "[+] Executing controlled follow-up..."
    )

    execution_result = (
        followup_executor.execute(
            action=action,
            session_path=session_path,
        )
    )

    if execution_result.success:
        print(
            "[+] Controlled follow-up completed."
        )
    else:
        print(
            "[!] Controlled follow-up did not complete successfully."
        )

    if execution_result.error:
        print(
            f"[!] {execution_result.error}"
        )

    if execution_result.stdout_excerpt.strip():
        print(
            "\nFollow-up output excerpt "
            "(redacted):"
        )
        print(
            execution_result.stdout_excerpt
        )

    if execution_result.output_file:
        print(
            "[+] Follow-up evidence file: "
            f"{execution_result.output_file}"
        )

    return {
        "status": (
            "completed"
            if execution_result.success
            else "failed"
        ),
        "hypothesis_index": hypothesis_index,
        "hypothesis_title": hypothesis.title,
        "action": action,
        "command_preview": action.command_preview,
        "verification_result": verification_result,
        "risk_result": risk_result,
        "execution_result": execution_result,
    }




def run_controlled_followups(
    ai_result: Any,
    parsed_output: dict[str, Any],
    session_path: Path,
    followup_planner: FollowupPlanner,
    followup_verifier: FollowupVerifier,
    followup_risk_analyzer: FollowupRiskAnalyzer,
    followup_executor: FollowupExecutor,
    session_manager: SessionManager,
    session: Any,
) -> list[dict[str, Any]]:
    """Allow multiple human-selected follow-up paths before finishing.

    Keeps the original, proven verifier/risk/executor implementation.
    Repeated paths/actions are tracked to avoid accidental duplicate execution.
    """
    max_actions = max(1, min(int(
        (followup_planner.policy.get("general") or {}).get(
            "max_followups_per_host", 8
        )
    ), 12))
    results: list[dict[str, Any]] = []
    executed: set[tuple[int | None, str | None]] = set()
    while len(results) < max_actions:
        result = run_controlled_followup(
            ai_result=ai_result,
            parsed_output=parsed_output,
            session_path=session_path,
            followup_planner=followup_planner,
            followup_verifier=followup_verifier,
            followup_risk_analyzer=followup_risk_analyzer,
            followup_executor=followup_executor,
            session_manager=session_manager,
            session=session,
            excluded=executed,
        )
        if not result or result.get("status") == "skipped":
            break
        action = result.get("action")
        action_id = getattr(action, "action_id", result.get("action_id"))
        key = (result.get("hypothesis_index"), action_id)
        results.append(result)
        executed.add(key)
        if len(results) >= max_actions:
            print("[+] Per-host follow-up limit reached.")
            break
        if input("\nSelect another hypothesis/action? [yes/no]: ").strip().lower() not in {"yes", "y"}:
            break
    return results


def verify_and_assess(
    command: Command,
    command_preview: list[str],
    verifier: CommandVerifier,
    risk_analyzer: RiskAnalyzer,
    session_manager: SessionManager,
    session: Any,
) -> tuple[Any, Any] | None:
    verification = verifier.verify(command)

    if not verification.approved:
        print("[!] Command verification failed.")
        display_verification_issues(verification)
        return None

    print("[+] Command passed verification.")

    risk_result = risk_analyzer.analyze(command)
    display_risk_result(risk_result)

    if risk_result.should_block:
        print("[!] Command blocked by Risk Analyzer.")
        return None

    if risk_result.requires_approval:
        print("[!] This command requires explicit approval.")

        if not request_user_approval():
            print("[!] User denied execution.")
            return None

        print("[+] User approval recorded.")

    elif risk_result.can_auto_execute:
        print("[+] Low-risk command approved automatically.")

    else:
        print("[!] Unknown risk decision. Blocking by default.")
        return None

    session_manager.add_command(session, command_preview)

    return verification, risk_result



def create_validation_result(
    validation_engine: ValidationEngine,
    host: str,
    execution_result: Any,
    session_path: Path,
    web_target: WebTarget | None = None,
) -> ValidationResult:
    result = ValidationResult()

    parsed_output = getattr(
        execution_result,
        "parsed_output",
        {},
    ) or {}

    if not getattr(
        execution_result,
        "success",
        False,
    ):
        result.errors.append(
            "Validation skipped because reconnaissance failed."
        )
        return result

    if not parsed_output:
        result.errors.append(
            "Validation skipped because no parsed Nmap output was available."
        )
        return result

    try:
        return validation_engine.validate(
            host=host,
            parsed_output=parsed_output,
            session_path=session_path,
            web_target=web_target,
        )

    except Exception as error:
        result.errors.append(
            "Validation engine could not complete: "
            f"{type(error).__name__}: {error}"
        )
        return result


# Legacy AI-generated command execution removed in v1.9.
# All executable follow-ups now use run_controlled_followup().

def main() -> None:
    terminal.configure(verbose='--verbose' in sys.argv, no_color='--no-color' in sys.argv)
    terminal.banner()

    session = None
    session_manager = None

    try:
        target = validate_target(
            input("Enter private IP or CIDR network: ")
        )
        web_base_url = input(
            "Optional web application URL for scoped web checks (e.g. "
            "http://<target-ip>:3333/; Enter to skip): "
        ).strip() or None
        web_target = None
        if web_base_url:
            if is_network_target(target):
                raise ValueError("Web URL may only be provided for a single private host IP.")
            web_target = WebTarget.from_url(target, web_base_url)
            web_base_url = web_target.url
            print(f"[+] Validated web application target: {web_base_url}")
        # A DVWA assessment automatically schedules LOW, MEDIUM and HIGH.
        # These are three distinct verified request contexts, not a mythical
        # combined security level. The initial passive crawl uses LOW; active
        # proofs later validate their respective profiles individually.
        dvwa_security_level = None
        dvwa_php_session = ''
        web_session_cookies = {}
        if web_target and urlsplit(web_target.url).path.rstrip('/') == '/DVWA':
            dvwa_security_level = 'all'
            dvwa_php_session = os.environ.get('PENASSIST_DVWA_SESSION', '').strip()
            if not dvwa_php_session:
                if input('Use an authenticated DVWA PHPSESSID cookie? [yes/NO]: ').strip().lower()=='yes':
                    dvwa_php_session = getpass.getpass('PHPSESSID (hidden, not saved): ').strip()
            if dvwa_php_session and not re.fullmatch(r'[A-Za-z0-9,-]{8,128}',dvwa_php_session):
                raise ValueError('DVWA PHPSESSID cookie contains unsupported characters.')
            web_session_cookies = {'security': 'low'}
            if dvwa_php_session:
                web_session_cookies['PHPSESSID'] = dvwa_php_session
            print('[profile] DVWA comparison selected automatically: LOW -> MEDIUM -> HIGH')
            print('[profile] Initial form discovery uses LOW; each active proof verifies its own profile.')
            print('[profile] Security levels will be recorded separately in the same HTML/JSON report.')
        with open("config/web_attack_policy.yaml", encoding="utf-8") as fp:
            web_attack_policy = yaml.safe_load(fp) or {}
        with open("config/replanning_policy.yaml", encoding="utf-8") as fp:
            replanning_policy = yaml.safe_load(fp) or {}
        with open("config/dvwa_demo_policy.yaml", encoding="utf-8") as fp:
            dvwa_demo_policy = yaml.safe_load(fp) or {}
        with open("config/metasploit_exploitation_policy.yaml", encoding="utf-8") as fp:
            msf_exploitation_policy = yaml.safe_load(fp) or {}

        registry = ToolRegistry()
        verifier = CommandVerifier(registry)
        risk_analyzer = RiskAnalyzer(registry)
        session_manager = SessionManager()
        executor = Executor(registry)
        validation_engine = ValidationEngine()

        # Controlled follow-up pipeline. AI does not build executable commands.
        followup_planner = FollowupPlanner()
        followup_planner.web_target = web_target
        followup_verifier = FollowupVerifier(
            followup_planner
        )
        followup_risk_analyzer = FollowupRiskAnalyzer()
        followup_executor = FollowupExecutor()
        metasploit_engine = MetasploitIntegration()
        module_roots = msf_exploitation_policy.get("module_roots") or None
        supervised_policy_path = Path("config/metasploit_supervised_execution.yaml")
        if supervised_policy_path.is_file():
            with supervised_policy_path.open(encoding="utf-8") as fp:
                supervised_policy = yaml.safe_load(fp) or {}
        else:
            supervised_policy = {"enable_module_checks": True, "enable_exploit_execution": False}
        metasploit_supervised = MetasploitSupervisedExecution(supervised_policy)
        metasploit_exploit_planner = MetasploitExploitWorkflow(
            roots=module_roots,
            max_candidates=msf_exploitation_policy.get("max_candidates", 12),
            max_indexed=msf_exploitation_policy.get("max_indexed", 15000),
        )

        # Metasploit can operate from observed Nmap services even if the
        # optional OpenAI configuration is not ready.
        try:
            ai_reasoner = AIReasoner()
        except Exception as ai_setup_error:
            ai_reasoner = None
            print(f"[!] AI reasoning initialization unavailable: {ai_setup_error}")

        report_generator = ReportGenerator()

        session = session_manager.create_session(target)
        session_path = Path(session.session_path)

        raw_directory = session_path / "raw"
        raw_directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        nmap_tool = registry.get_tool("nmap")

        if nmap_tool is None:
            raise RuntimeError("Nmap is not configured.")

        print(f"\n[+] Session ID: {session.session_id}")
        print(f"[+] Session directory: {session.session_path}")

        discovery_record = None

        # ==========================================
        # HOST DISCOVERY
        # ==========================================

        if is_network_target(target):
            print("\n[1/7] Host discovery...")

            discovery_output_file = (
                raw_directory
                / "discovery.xml"
            )

            discovery_command = Command(
                tool_name="nmap",
                target=target,
                arguments=["-sn"],
                purpose="identify live hosts",
                phase="discovery",
                generated_by="system",
                output_file=discovery_output_file,
                session_path=session_path,
            )

            discovery_preview = build_command_preview(
                executable=nmap_tool.executable,
                arguments=discovery_command.arguments,
                output_file=discovery_output_file,
                target=target,
            )

            print(
                "Command: "
                + " ".join(discovery_preview)
            )

            gate = verify_and_assess(
                command=discovery_command,
                command_preview=discovery_preview,
                verifier=verifier,
                risk_analyzer=risk_analyzer,
                session_manager=session_manager,
                session=session,
            )

            if gate is None:
                safely_update_session_status(
                    session_manager,
                    session,
                    "blocked",
                )
                return

            (
                discovery_verification,
                discovery_risk,
            ) = gate

            discovery_execution = executor.execute(
                discovery_command
            )

            if not getattr(
                discovery_execution,
                "success",
                False,
            ):
                print(
                    "[!] Host discovery failed: "
                    f"{getattr(discovery_execution, 'error', 'unknown error')}"
                )

                safely_update_session_status(
                    session_manager,
                    session,
                    "discovery_failed",
                )
                return

            live_hosts = extract_live_hosts(
                getattr(
                    discovery_execution,
                    "parsed_output",
                    {},
                )
                or {}
            )

            discovery_record = {
                "command": discovery_command,
                "command_preview": discovery_preview,
                "verification_result": discovery_verification,
                "risk_result": discovery_risk,
                "execution_result": discovery_execution,
                "live_hosts": live_hosts,
            }

            print(
                f"[+] Live hosts discovered: "
                f"{len(live_hosts)}"
            )

            for live_host in live_hosts:
                print(f"    - {live_host}")

            if not live_hosts:
                print("[!] No live hosts discovered.")

        else:
            live_hosts = [target]

        # ==========================================
        # RECONNAISSANCE
        # ==========================================

        print(
            f"\n[2/7] Reconnaissance targets: "
            f"{len(live_hosts)}"
        )

        default_arguments = [
            argument
            for argument in list(
                getattr(
                    nmap_tool,
                    "default_args",
                    [
                        "-sV",
                        "-Pn",
                        "--version-light",
                    ],
                )
            )
            if argument != "-sn"
        ]

        scan_records = []

        for index, host in enumerate(
            live_hosts,
            start=1,
        ):
            print(
                f"\n[3/7] Scanning host "
                f"{index}/{len(live_hosts)}: "
                f"{host}"
            )

            safe_host_name = (
                host.replace(":", "_")
                .replace("/", "_")
            )

            output_file = (
                raw_directory
                / f"nmap_{safe_host_name}.xml"
            )

            command = Command(
                tool_name="nmap",
                target=host,
                arguments=default_arguments,
                purpose=(
                    "service and version reconnaissance"
                ),
                phase="reconnaissance",
                generated_by="system",
                output_file=output_file,
                session_path=session_path,
            )

            preview = build_command_preview(
                executable=nmap_tool.executable,
                arguments=command.arguments,
                output_file=output_file,
                target=host,
            )

            print(
                "Command: "
                + " ".join(preview)
            )

            gate = verify_and_assess(
                command=command,
                command_preview=preview,
                verifier=verifier,
                risk_analyzer=risk_analyzer,
                session_manager=session_manager,
                session=session,
            )

            if gate is None:
                continue

            verification, risk_result = gate

            execution_result = executor.execute(
                command
            )

            display_scan_results(
                host,
                execution_result,
            )

            # ==========================================
            # VALIDATION: NUCLEI + SAFE NSE
            # ==========================================

            print(
                f"\n[4/7] Validation (Nuclei + safe NSE): "
                f"{host}"
            )

            validation_result = create_validation_result(
                validation_engine=validation_engine,
                host=host,
                execution_result=execution_result,
                session_path=session_path,
                web_target=web_target if web_target and host == web_target.host else None,
            )

            display_validation_results(
                validation_result
            )

            # ==========================================
            # APPLICATION DISCOVERY (no attack execution)
            # ==========================================
            attack_surface = None
            web_attack_results: list[dict[str, Any]] = []
            replanning_record = None
            use_ai_replanning = False
            if web_target and host == web_target.host and web_attack_policy.get("enabled", True):
                print(f"\n[+] Discovering forms under {web_target.url}...")
                try:
                    attack_surface = WebDiscovery(
                        max_pages=web_attack_policy.get("max_pages", 65),
                        max_depth=web_attack_policy.get("max_depth", 3),
                        timeout=web_attack_policy.get("request_timeout_seconds", 8),
                        supplemental_paths=web_attack_policy.get("supplemental_paths", []),
                        cookies=web_session_cookies,
                    ).discover(web_target)
                    print(f"[+] Web pages: {len(attack_surface.pages)} | GET/POST forms: {len(attack_surface.forms)}")
                    print("[meaning] Pages are locations the crawler reached; forms are user inputs it can inspect. This is not a complete map of the application.")
                    for warning in attack_surface.coverage.get("warnings", []):
                        print(f"[coverage] {warning}")
                    # Keep asking for explicitly authorized paths, even when
                    # the first additional path contains zero forms. Stop on
                    # blank input, configured path cap or request cap.
                    manual_paths_seen: set[str] = set()
                    maximum_manual_paths = max(0, min(int(web_attack_policy.get("max_manual_paths", 8)), 16))
                    total_request_budget = max(1, min(int(web_attack_policy.get("manual_path_request_budget", 65)), 100))
                    manual_requests = 0
                    if not attack_surface.forms:
                        print("[coverage] No forms discovered yet; unlinked routes may still exist.")
                    for path_index in range(maximum_manual_paths):
                        remaining = total_request_budget - manual_requests
                        if remaining <= 0:
                            print("[discovery] Additional-path request budget exhausted.")
                            break
                        extra_path = input(
                            f"Additional in-scope path [{path_index+1}/{maximum_manual_paths}] "
                            "(e.g. /internal/; Enter=finish): "
                        ).strip()
                        if not extra_path:
                            break
                        candidate_url = urljoin(web_target.url, extra_path.lstrip('/'))
                        if (not re.fullmatch(r'/[A-Za-z0-9._~/-]{0,119}',extra_path)
                                or extra_path.startswith('//')
                                or any(x in ('.','..') for x in extra_path.split('/'))
                                or not web_target.contains(candidate_url)):
                            print("[discovery] Invalid or out-of-scope path; not requested.")
                            continue
                        if candidate_url in manual_paths_seen or candidate_url in attack_surface.pages:
                            print("[discovery] This path was already inspected; choose another.")
                            continue
                        manual_paths_seen.add(candidate_url)
                        print("[discovery] Inspecting authorized application path: " + candidate_url)
                        additional = WebDiscovery(
                            max_pages=min(remaining, web_attack_policy.get("max_pages", 65)),
                            max_depth=web_attack_policy.get("max_depth", 3),
                            timeout=web_attack_policy.get("request_timeout_seconds", 8),
                            supplemental_paths=[extra_path],
                            cookies=web_session_cookies,
                        ).discover(web_target, seed_paths_only=True)
                        manual_requests += int((additional.coverage.get("stats") or {}).get("attempted", 0))
                        attack_surface = merge_discovery(attack_surface, additional)
                        print(f"[discovery] Total pages: {len(attack_surface.pages)} | "
                              f"Forms: {len(attack_surface.forms)} | "
                              f"Manual requests: {manual_requests}/{total_request_budget}")
                    if terminal.verbose:
                        for form in attack_surface.forms[:20]:
                            print(f"    {form.method} {form.url} | inputs: {', '.join(form.parameters)}")
                    else:
                        print("[i] Full form inventory is in the HTML report; use --verbose to list here.")
                except Exception as web_exc:
                    print(f"[!] Web discovery error: {type(web_exc).__name__}: {web_exc}")

            # ==========================================
            # OPENAI REASONING
            # ==========================================

            print(
                f"\n[5/7] AI reasoning: "
                f"{host}"
            )

            ai_result = None
            ai_error = None
            ai_followup = None  # legacy field; AI commands are no longer executed
            controlled_followup = None
            controlled_followups: list[dict[str, Any]] = []
            metasploit_results: list[dict[str, Any]] = []
            metasploit_exploit_review: dict[str, Any] | None = None

            parsed_output = getattr(
                execution_result,
                "parsed_output",
                {},
            ) or {}

            # v2.3: the AI may now replan from Nmap/NSE/Nuclei evidence
            # WITHOUT requiring a web URL or a discovered form.
            if replanning_policy.get("enabled", True) and parsed_output:
                if ai_reasoner is not None and getattr(ai_reasoner, "client", None) is not None:
                    use_ai_replanning = input(
                        "Use human-supervised AI replanning across observed services/web tests? [yes/NO]: "
                    ).strip().lower() == "yes"
                else:
                    print("[i] AI replanning unavailable without an OpenAI client. Manual actions remain available.")

            if (
                ai_reasoner is not None
                and getattr(ai_reasoner, "client", None) is not None
                and getattr(execution_result, "success", False)
                and parsed_output
            ):
                try:
                    ai_result = (
                        ai_reasoner.analyze(
                            parsed_output=(
                                parsed_output
                            ),
                            validation_result=(
                                validation_result
                            ),
                            attack_surface=attack_surface,
                        )
                    )

                    display_ai_result(
                        ai_result
                    )

                    # AI recommendations are advisory only.
                    # The user selects a hypothesis, then PenAssist builds a
                    # deterministic allow-listed follow-up locally.
                    if not use_ai_replanning:
                        controlled_followups = run_controlled_followups(
                            ai_result=ai_result,
                            parsed_output=parsed_output,
                            session_path=session_path,
                            followup_planner=followup_planner,
                            followup_verifier=followup_verifier,
                            followup_risk_analyzer=followup_risk_analyzer,
                            followup_executor=followup_executor,
                            session_manager=session_manager,
                            session=session,
                        )

                except Exception as error:
                    ai_error = (
                        f"{type(error).__name__}: "
                        f"{error}"
                    )

                    print(
                        "[!] AI reasoning unavailable: "
                        f"{ai_error}"
                    )

            else:
                if ai_reasoner is None or getattr(ai_reasoner, "client", None) is None:
                    ai_error = "AI reasoning unavailable: no initialized OpenAI client. Reconnaissance and manual approved checks remain available."
                else:
                    ai_error = "AI reasoning skipped: reconnaissance did not complete or parsed evidence is missing."
                print(f"[!] {ai_error}")

            # v2.3: replanning can cover FTP/SSH/SMB/HTTP/proxy even with no
            # web application URL. Every chosen test is revalidated and approved.
            if use_ai_replanning:
                try:
                    # The replanner must see all discovered, in-scope inputs,
                    # including those from an application with security profiles.
                    # Runtime cookies are ephemeral and never passed to the LLM.
                    replanning_web_policy = dict(web_attack_policy)
                    if web_target and host == web_target.host and web_session_cookies:
                        replanning_web_policy['_runtime_cookies'] = dict(web_session_cookies)
                        replanning_web_policy['_runtime_profile'] = 'LOW' if dvwa_security_level == 'all' else dvwa_security_level
                    replanner = EvidenceReplanner(
                        policy=replanning_policy, web_policy=replanning_web_policy,
                        ai_client=ai_reasoner.client, model=ai_reasoner.model,
                    )
                    replanning_record = replanner.run(
                        target=(web_target if web_target and host == web_target.host else None),
                        surface=(attack_surface if web_target and host == web_target.host else None),
                        validation_result=validation_result,
                        session_path=session_path,
                        host=host,
                        parsed_output=parsed_output, print_func=terminal.line,
                    )
                    # Keep service verification distinct from application findings.
                    web_attack_results = [r for r in replanning_record.get("results", [])
                                          if r.get("kind") in ("SQLI", "HTML_REFLECTION")]
                    print(f"[+] Replanning stopped: {replanning_record.get('stop_reason')}")
                    print(f"[coverage] Candidate actions: {len(replanning_record.get('candidates', []))}"
                          f" | Outcomes recorded: {len(replanning_record.get('results', []))}"
                          f" | Max configured actions: {replanning_record.get('max_steps')}")
                    if dvwa_security_level == 'all':
                        print('[scope] Replanner web checks use the initial LOW context;'
                              ' independently approved Medium/High proofs follow in the assessment menu.')
                    print(f"[+] Decision trace: {replanning_record.get('audit_file')}")
                except Exception as exc:
                    print(f"[!] Replanning stopped safely: {type(exc).__name__}: {exc}")
            elif web_target and attack_surface is not None and host == web_target.host and dvwa_security_level not in ('medium','high','all'):
                try:
                    web_attack_results = interactive_web_attacks(
                        web_target, attack_surface, session_path, web_attack_policy, print_func=terminal.line
                    )
                except Exception as exc:
                    print(f"[!] Web application testing stopped safely: {type(exc).__name__}: {exc}")

            # Generalized evidence-linked exploitation planning. No application
            # name or hard-coded port is required. The Metasploit scanner indexes
            # only local module metadata, and weak product-name matches are
            # filtered before an operator ever reviews a candidate.
            demo_exploitation_results: list[dict[str, Any]] = []
            assessment_action_history: list[dict[str, Any]] = []
            closed_loop_record: dict[str, Any] | None = None
            dvwa_exploit_catalog: list[dict[str, Any]] = []  # Specialized lab adapter, if applicable
            exploitation_catalog: list[dict[str, Any]] = []
            if getattr(execution_result, "success", False) and parsed_output:
                if msf_exploitation_policy.get("enabled", True):
                    try:
                        metasploit_exploit_review = metasploit_exploit_planner.propose(
                            parsed_output, validation_result, ai_result,
                        )
                        # Research is read-only: do NOT add these leads to executable candidates.
                        metasploit_exploit_review = expand_metasploit_research(
                            metasploit_exploit_review, metasploit_exploit_planner,
                            parsed_output, application_evidence=(),
                        )
                        evidence_dir = session_path / "exploitation"
                        evidence_dir.mkdir(parents=True, exist_ok=True)
                        evidence_path = evidence_dir / "metasploit_exploit_candidates.json"
                        evidence_path.write_text(json.dumps(metasploit_exploit_review, indent=2), encoding="utf-8")
                        evidence_path.chmod(0o600)
                        metasploit_exploit_review["evidence_file"] = str(evidence_path)
                    except (OSError, ValueError) as error:
                        print(f"[!] Metasploit candidate analysis unavailable: {type(error).__name__}: {error}")
                        metasploit_exploit_review = {"status": "ERROR", "error": str(error), "candidates": []}

                # Keep bounded discovered-form verification available on any
                # supported target, including DVWA. Where DVWA has multiple
                # profiles, these generic checks run in the initial LOW context;
                # Medium/High specialized proofs remain separate.
                general_web_policy = dict(web_attack_policy)
                if web_target and host == web_target.host and web_session_cookies:
                    general_web_policy['_runtime_cookies'] = dict(web_session_cookies)
                    general_web_policy['_runtime_profile'] = 'LOW' if dvwa_security_level == 'all' else dvwa_security_level
                general_rows = build_general_catalog(
                    parsed_output,
                    web_target=web_target if web_target and host == web_target.host else None,
                    attack_surface=attack_surface,
                    web_results=web_attack_results,
                    metasploit_review=metasploit_exploit_review,
                    web_policy=general_web_policy,
                )
                present_general_catalog(general_rows, output_fn=terminal.line)
                # Restore the earlier evidence-based Metasploit service check
                # options EVEN when the exploit research index has no match.
                # `enable_legacy_auxiliary: false` disables the separate
                # post-menu stage, not individually approved menu actions.
                enable_msf_menu = msf_exploitation_policy.get(
                    'enable_evidence_linked_service_options', True)
                msf_options = create_metasploit_options(
                    parsed_output, ai_result, metasploit_exploit_review,
                    metasploit_engine,
                    web_url=(web_target.url if web_target and host == web_target.host else None),
                    allow_auxiliary=enable_msf_menu,
                )
                present_metasploit_options(msf_options, output_fn=terminal.line)
                show_metasploit_research(metasploit_exploit_review, output_fn=terminal.line)
                if dvwa_security_level == 'all':
                    print('[i] The general catalog summarizes generic verifiers and module leads; '
                          'supported application exploit proofs appear in the interactive menu below.')
                # Shared, reusable selection loop. Selecting one action must
                # never finish the assessment or bypass its own approval gate.
                assessment_action_history: list[dict[str, Any]] = []
                can_verify_web = bool(
                    web_target and attack_surface is not None and host == web_target.host
                )
                can_compare_profiles = bool(
                    web_target and host == web_target.host and dvwa_security_level == 'all'
                    and dvwa_demo_policy.get('enabled', False)
                    and AdaptiveDvwaAdapter(
                        dvwa_demo_policy, level='low', session_id=dvwa_php_session,
                    ).eligible(web_target)
                )
                # Keep the older application-specific adapter available when
                # its real forms match an authorized target. It is not used to
                # infer arbitrary exploitation capability on other targets.
                can_use_legacy_adapter = False
                if (not can_compare_profiles and web_target and attack_surface is not None
                        and host == web_target.host):
                    dvwa_exploit_catalog = build_exploit_catalog(
                        web_target, attack_surface, dvwa_demo_policy,
                        web_results=web_attack_results,
                    )
                    can_use_legacy_adapter = bool(
                        dvwa_demo_policy.get('enabled', False)
                        and any(x.get('eligible') for x in dvwa_exploit_catalog)
                    )
                    if not can_use_legacy_adapter:
                        dvwa_exploit_catalog = []

                def _run_web_verification():
                    nonlocal general_rows
                    extra = interactive_general_verification(
                        general_rows, web_target, session_path,
                        web_policy=general_web_policy, output_fn=terminal.line,
                    )
                    if extra:
                        web_attack_results.extend(extra)
                        general_rows = build_general_catalog(
                            parsed_output, web_target=web_target,
                            attack_surface=attack_surface, web_results=web_attack_results,
                            metasploit_review=metasploit_exploit_review,
                            web_policy=general_web_policy,
                        )
                    return extra

                def _run_metasploit_review():
                    return interactive_module_review(
                        general_rows, output_fn=terminal.line, session_path=session_path,
                        controller=metasploit_supervised,
                    )

                def _run_metasploit_service_checks():
                    # The integration recreates candidates and revalidates
                    # exact Nmap endpoints + built-in allowlisted modules.
                    # It already supports repeated selections, per-module
                    # approvals and separate audit logs without payloads.
                    results = metasploit_engine.interactive(
                        parsed_output=parsed_output, session_path=session_path,
                        web_base_url=(web_target.url if web_target and host == web_target.host else None),
                        output_fn=terminal.line,
                    )
                    metasploit_results.extend(results)
                    return results

                def _run_profile_family(family: str):
                    # Each selected family is tested at LOW, MEDIUM and HIGH
                    # separately; each request has its own exact approval.
                    records = interactive_all_dvwa_levels(
                        web_target, session_path, dvwa_demo_policy,
                        session_id=dvwa_php_session, output_fn=terminal.line,
                        selected_families=[family],
                    )
                    demo_exploitation_results.extend(records)
                    return records

                def _run_legacy_lab():
                    records = interactive_dvwa_lab_suite(
                        web_target, attack_surface, session_path, dvwa_demo_policy,
                        verified_web_results=web_attack_results,
                        print_func=terminal.line,
                    )
                    demo_exploitation_results.extend(records)
                    return records

                def _run_metasploit_feasibility():
                    # Preserve the legacy feasibility explanation first.
                    legacy = review_metasploit_exploit_feasibility(
                        msf_options, output_fn=terminal.line)
                    # Incorporate completed authorized application proofs.
                    # This is a separate research menu, NEVER the exploit executor.
                    updated = expand_metasploit_research(
                        metasploit_exploit_review, metasploit_exploit_planner,
                        parsed_output, application_evidence=demo_exploitation_results,
                    )
                    researched = review_metasploit_research(updated, output_fn=terminal.line)
                    return researched if updated.get("research_leads") else legacy

                def _available_actions(done: set[str]) -> list[AssessmentAction]:
                    actions: list[AssessmentAction] = []
                    if can_verify_web and any(
                        r.get('capability') == 'APPROVAL_REQUIRED'
                        and r.get('type') == 'WEB_VERIFICATION' for r in general_rows
                    ):
                        actions.append(AssessmentAction(
                            key='WEB_INPUT_VERIFICATION', category='Web verification',
                            title='Choose a discovered input for bounded verification',
                            detail='Pick a remaining input; each active check needs separate approval',
                            run=_run_web_verification, repeatable=True,
                        ))
                    if can_compare_profiles:
                        for family, (_, title, risk, _) in DVWA_ACTIONS.items():
                            if 'PROFILE-'+family in done:
                                continue
                            supported = 'LOW/MEDIUM' if family == '4' else 'LOW/MEDIUM/HIGH'
                            actions.append(AssessmentAction(
                                key='PROFILE-'+family,
                                category='Supported application proofs',
                                title=title,
                                detail=f'{supported} | risk={risk} | individual approval per test',
                                run=lambda choice=family: _run_profile_family(choice),
                            ))
                    if can_use_legacy_adapter and 'LAB_LEGACY' not in done:
                        actions.append(AssessmentAction(
                            key='LAB_LEGACY', category='Supported application proofs',
                            title='Discovered-form specialized lab proof menu',
                            detail='Only available for the positively matched authorized adapter',
                            run=_run_legacy_lab,
                        ))
                    # Metasploit exploit-module assessment is a FIRST-CLASS
                    # possible attack path; service scanners are secondary.
                    # Without a real correlated module, provide a read-only
                    # feasibility review and never invent an exploit.
                    if not msf_options.has_exploit_review and 'MSF_EXPLOIT_FEASIBILITY' not in done:
                        actions.append(AssessmentAction(
                            key='MSF_EXPLOIT_FEASIBILITY',
                            category='Possible exploitation paths — Metasploit',
                            title='Assess Metasploit exploit-module feasibility (no matching lead yet)',
                            detail='Read-only: service/CVE evidence and AI hypothesis do not establish a runnable exploit',
                            run=_run_metasploit_feasibility,
                        ))
                    if msf_options.has_exploit_review and any(
                        r.get('type') == 'METASPLOIT_REVIEW' for r in general_rows
                    ):
                        actions.append(AssessmentAction(
                            key='MSF_MODULE_REVIEW', category='Possible exploitation paths — Metasploit',
                            title='Choose a Metasploit candidate for compatibility review or check',
                            detail='Product-name matches are not verified exploits; exact policy + check + approval needed',
                            run=_run_metasploit_review, repeatable=True,
                        ))
                    if msf_options.has_auxiliary and 'MSF_AUXILIARY_CHECKS' not in done:
                        actions.append(AssessmentAction(
                            key='MSF_AUXILIARY_CHECKS',
                            category='Supporting validation — Metasploit scanners',
                            title='Select approved Metasploit service checks from observed ports',
                            detail=(f'{len(msf_options.auxiliary)} local Nmap-backed option(s); '
                                    'service scans are not exploit execution'),
                            run=_run_metasploit_service_checks,
                        ))
                    return actions

                # The preliminary replanner and live exploitation share one
                # evidence context without mixing unverified hypotheses and
                # server-confirmed outcomes. AI advice cannot create/execute
                # actions; candidates still come from the existing registries.
                feedback_loop = ClosedLoopAssessment(
                    session_path,
                    ai_client=(ai_reasoner.client if use_ai_replanning
                               and ai_reasoner is not None else None),
                    model=(ai_reasoner.model if ai_reasoner is not None else 'gpt-5.6'),
                    max_ai_calls=int(replanning_policy.get('max_post_exploit_ai_decisions', 16)),
                )
                feedback_loop.seed_reconnaissance(parsed_output, validation_result, msf_options)
                if replanning_record:
                    feedback_loop.seed_initial_replanning(replanning_record.get('results') or [])

                def _update_feedback(action, event, result, remaining):
                    suggestion = feedback_loop.observe(
                        action_key=action.key, result=result, remaining_actions=remaining,
                        execution_error=bool(event.get('error_type')),
                    )
                    target_key = suggestion.get('action_id')
                    if target_key == 'STOP':
                        terminal.line('[closed loop] No recommended follow-up. '
                                      'The operator can still select any remaining listed action.')
                    else:
                        terminal.line('[closed loop] Next candidate: ' + str(target_key)
                                      + ' | ' + str(suggestion.get('mode')))
                        terminal.line('[reason] ' + str(suggestion.get('rationale')))
                    terminal.line('[evidence] Outcome fed back into the assessment ledger; '
                                  'the next action still requires human selection and approval.')
                    return suggestion

                assessment_action_history = run_assessment_action_menu(
                    _available_actions, session_path, output_fn=terminal.line,
                    after_action=_update_feedback,
                )
                closed_loop_record = feedback_loop.snapshot()
                if closed_loop_record.get('events'):
                    terminal.line('[evidence] Closed-loop timeline: '
                                  + str(feedback_loop.path))

                # Persist final candidate/check statuses after *all* selected
                # actions, so HTML/JSON reports reflect the whole session.
                if metasploit_exploit_review is not None:
                    # Refresh read-only research after the interactive proofs.
                    # Original supervised candidates are kept exactly as before.
                    metasploit_exploit_review = expand_metasploit_research(
                        metasploit_exploit_review, metasploit_exploit_planner,
                        parsed_output, application_evidence=demo_exploitation_results,
                    )
                    research_file = session_path / "exploitation" / "metasploit_research_leads.json"
                    research_file.write_text(
                        json.dumps({"research_leads": metasploit_exploit_review["research_leads"],
                                    "research_execution_policy": "READ_ONLY_NO_CHECK_NO_EXPLOIT_NO_PAYLOAD"},
                                   indent=2), encoding="utf-8")
                    research_file.chmod(0o600)
                    attempts = [dict(module=x.get('module'), target=x.get('target'),
                                     check_status=x.get('check_status'),
                                     execution_status=x.get('execution_status'),
                                     evidence_file=x.get('execution_evidence'))
                                for x in general_rows if x.get('execution_evidence')]
                    if attempts:
                        metasploit_exploit_review['supervised_attempts'] = attempts
                        for original in metasploit_exploit_review.get('candidates', []):
                            for attempt in attempts:
                                if (original.get('module') == attempt['module']
                                        and f"{original.get('target')}:{original.get('port')}" == attempt['target']):
                                    original.update(check_status=attempt['check_status'],
                                        execution_status=attempt['execution_status'],
                                        execution_evidence=attempt['evidence_file'])
                        review_file = session_path / 'exploitation' / 'metasploit_exploit_candidates.json'
                        review_file.write_text(json.dumps(metasploit_exploit_review, indent=2), encoding='utf-8')
                        review_file.chmod(0o600)
                exploitation_catalog = public_catalog(general_rows)
                path = save_catalog(general_rows, session_path)
                print('[evidence] General assessment catalog: ' + path)
                if assessment_action_history:
                    print('[evidence] Assessment action history: '
                          + str(session_path / 'exploitation' / 'assessment_action_history.json'))
            # Legacy version/title auxiliary checks remain opt-in for
            # compatibility, but do not run by default (already covered
            # by Nmap/NSE/Nuclei and often redundant).
            if (msf_exploitation_policy.get("enable_legacy_auxiliary", False)
                    and not metasploit_results):
                print("[recon] Optional legacy Metasploit auxiliary service checks")
                if getattr(execution_result, "success", False) and parsed_output:
                    try:
                        metasploit_results = metasploit_engine.interactive(
                            parsed_output=parsed_output,
                            session_path=session_path,
                            web_base_url=web_base_url,
                        )
                    except Exception as error:
                        print(f"[!] Metasploit auxiliary checks failed: {error}")
                        metasploit_results = [{"status": "error", "error": str(error)}]

            scan_records.append(
                {
                    "target": host,
                    "command": command,
                    "command_preview": preview,
                    "verification_result": verification,
                    "risk_result": risk_result,
                    "execution_result": execution_result,
                    "validation_result": validation_result,
                    "ai_result": ai_result,
                    "ai_error": ai_error,
                    "ai_followup": ai_followup,
                    "controlled_followup": controlled_followup,
                    "controlled_followups": controlled_followups,
                    "metasploit_results": metasploit_results,
                    "metasploit_exploit_review": metasploit_exploit_review,
                    "web_target": web_target.url if web_target and host == web_target.host else None,
                    "attack_surface": attack_surface.as_dict() if attack_surface else None,
                    "web_attack_results": web_attack_results,
                    "replanning": replanning_record,
                    "demo_exploitation_results": demo_exploitation_results,
                    "assessment_action_history": assessment_action_history,
                    "closed_loop_assessment": closed_loop_record,
                    "application_security_profile_requested": ("LOW, MEDIUM, HIGH" if dvwa_security_level == "all" else dvwa_security_level),
                    "dvwa_exploit_catalog": dvwa_exploit_catalog,
                    "exploitation_catalog": exploitation_catalog,
                }
            )

        # ==========================================
        # REPORT
        # ==========================================

        print(
            "\n[7/7] Generating session report..."
        )

        final_status = (
            "completed"
            if scan_records
            else "completed_no_scans"
        )

        session_manager.update_status(
            session,
            final_status,
        )

        report_paths = report_generator.generate(
            session=session,
            requested_target=target,
            discovery_record=discovery_record,
            scan_records=scan_records,
        )

        print("[+] Session report generated.")
        print(f"[+] HTML: {report_paths['html']}")
        print(f"[+] JSON: {report_paths['json']}")

        print("\nOpen with:")
        print(
            f"xdg-open "
            f"{report_paths['html']}"
        )

    except KeyboardInterrupt:
        print("\n[!] Operation cancelled.")

        safely_update_session_status(
            session_manager,
            session,
            "cancelled",
        )
        sys.exit(130)

    except Exception as error:
        print(
            f"\n[!] "
            f"{type(error).__name__}: "
            f"{error}"
        )

        safely_update_session_status(
            session_manager,
            session,
            "error",
        )
        sys.exit(1)


if __name__ == "__main__":
    main()
