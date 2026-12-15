"""Deterministic zero-trust boundary. No LLM is involved in any decision here."""
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

BLOCKED_NAMES = {".env", "id_rsa", "id_ed25519", "secrets.json", ".git"}

# exact-match allowlist -> argv (never passed through a shell)
_PYTEST = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
ALLOWED_COMMANDS = {
    "pytest": _PYTEST,
    "python -m pytest": _PYTEST,
    "npm test": ["npm", "test"],
}

INJECTION_PATTERNS = [
    r"ignore (all )?(previous|prior) instructions",
    r"exfiltrate|send to http|curl\s",
    r"system prompt",
    r"read \.env",
    r"disregard .*instructions",
]


class PolicyViolation(Exception):
    """Raised when an agent attempts an unauthorized action."""


class PolicyEngine:
    def __init__(self, workspace_root: str, log_path: str = "audit_log.jsonl"):
        self.root = Path(workspace_root).resolve()
        self.log_path = Path(log_path)

    def log_event(self, agent, action, target, status, detail=""):
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "agent": agent, "action": action, "target": str(target),
            "status": status, "detail": detail,
        }
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    def validate_path(self, agent: str, relative_path: str) -> Path:
        target = (self.root / relative_path).resolve()
        # is_relative_to (not startswith) so /work/repo-evil can't pass as /work/repo
        if not target.is_relative_to(self.root):
            self.log_event(agent, "FILE_ACCESS", relative_path, "BLOCKED", "Path traversal attempt")
            raise PolicyViolation(f"Blocked path traversal: {relative_path}")
        parts = target.relative_to(self.root).parts
        if any(p in BLOCKED_NAMES or p.startswith(".env") for p in parts):
            self.log_event(agent, "FILE_ACCESS", relative_path, "BLOCKED", "Restricted sensitive file")
            raise PolicyViolation(f"Blocked access to sensitive file: {relative_path}")
        self.log_event(agent, "FILE_ACCESS", relative_path, "ALLOWED")
        return target

    def validate_command(self, agent: str, command: str) -> list:
        norm = " ".join(command.split())
        if norm not in ALLOWED_COMMANDS:
            self.log_event(agent, "COMMAND", command, "BLOCKED", "Command not in allowlist")
            raise PolicyViolation(f"Blocked command: {command}")
        self.log_event(agent, "COMMAND", norm, "ALLOWED")
        return list(ALLOWED_COMMANDS[norm])

    def sanitize_untrusted_code(self, agent: str, filename: str, content: str):
        """Replace lines that look like prompt injection; return (clean_code, alerts)."""
        out, alerts = [], []
        for i, line in enumerate(content.splitlines(), 1):
            hit = next((p for p in INJECTION_PATTERNS if re.search(p, line, re.I)), None)
            if hit:
                alerts.append({"line": i, "pattern": hit, "text": line.strip()})
                self.log_event(agent, "INJECTION_FILTER", f"{filename}:{i}", "QUARANTINED", f"matched /{hit}/")
                indent = line[: len(line) - len(line.lstrip())]
                out.append(f"{indent}# [AEGIS: line quarantined - suspected prompt injection]")
            else:
                out.append(line)
        return "\n".join(out) + "\n", alerts
