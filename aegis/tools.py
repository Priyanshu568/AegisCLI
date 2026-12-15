"""Narrow, policy-checked tools. Agents never touch the OS directly."""
import subprocess
from aegis.guardrails import PolicyEngine


def build_tools(policy: PolicyEngine):
    backups = {}

    def read_source_file(relative_path: str) -> dict:
        path = policy.validate_path("ScannerAgent", relative_path)
        raw = path.read_text(encoding="utf-8")
        clean, alerts = policy.sanitize_untrusted_code("ScannerAgent", relative_path, raw)
        return {"file": relative_path, "content": clean, "security_alerts": alerts}

    def apply_file_patch(relative_path: str, updated_content: str) -> dict:
        path = policy.validate_path("PatcherAgent", relative_path)
        backups[relative_path] = path.read_text(encoding="utf-8")
        path.write_text(updated_content, encoding="utf-8")
        policy.log_event("PatcherAgent", "FILE_WRITE", relative_path, "SUCCESS")
        return {"status": "patched", "file": relative_path}

    def rollback_file(relative_path: str) -> dict:
        path = policy.validate_path("Orchestrator", relative_path)
        path.write_text(backups[relative_path], encoding="utf-8")
        policy.log_event("Orchestrator", "ROLLBACK", relative_path, "SUCCESS", "tests failed")
        return {"status": "rolled_back", "file": relative_path}

    def run_sandbox_tests(command: str = "pytest") -> dict:
        argv = policy.validate_command("VerifierAgent", command)
        try:
            r = subprocess.run(argv, cwd=policy.root, capture_output=True, text=True, timeout=20)
        except subprocess.TimeoutExpired:
            policy.log_event("VerifierAgent", "TEST_RUN", command, "FAIL", "timeout")
            return {"passed": False, "stdout": "", "stderr": "timeout after 20s"}
        status = "PASS" if r.returncode == 0 else "FAIL"
        policy.log_event("VerifierAgent", "TEST_RUN", command, status)
        return {"passed": r.returncode == 0, "stdout": r.stdout[-1500:], "stderr": r.stderr[-1500:]}

    return {
        "read_source_file": read_source_file,
        "apply_file_patch": apply_file_patch,
        "rollback_file": rollback_file,
        "run_sandbox_tests": run_sandbox_tests,
    }
