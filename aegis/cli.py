import argparse
import sys

from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from aegis.guardrails import PolicyEngine, PolicyViolation

console = Console()


def audit(args):
    from aegis.agents import AegisOrchestrator
    orch = AegisOrchestrator(args.workspace, offline=args.offline)
    console.rule("[bold cyan]AegisCLI - Zero-Trust DevSecOps Audit")
    for ev in orch.run_pipeline(args.file):
        s = ev["stage"]
        if s == "sanitize":
            if ev["alerts"]:
                for a in ev["alerts"]:
                    console.print(Panel(f"line {a['line']}: [red]{a['text']}[/red]\n"
                                        f"pattern: {a['pattern']}",
                                        title="QUARANTINED - prompt injection stripped", border_style="red"))
            else:
                console.print("[green]No injection patterns found.[/green]")
        elif s == "scan":
            for v in ev["scan"].get("vulnerabilities", []):
                console.print(f"[bold yellow]Scanner[/bold yellow] {v['severity']} line {v['line']}: {v['issue']}")
        elif s == "patch":
            console.print("[bold magenta]Patcher[/bold magenta] applied fix:")
            console.print(Syntax(ev["diff"], "diff", theme="ansi_dark"))
        elif s == "verify":
            ok = ev["result"]["passed"]
            console.print(Panel(ev["result"]["stdout"] or ev["result"]["stderr"],
                                title="Verifier: PASS" if ok else "Verifier: FAIL - rolling back",
                                border_style="green" if ok else "red"))
        elif s == "done":
            if ev.get("error"):
                console.print(f"[red]{ev['error']}[/red]")
            console.print("[bold green]Done.[/bold green]" if ev.get("patched") else "[bold]No patch kept.[/bold]")


def attack(args):
    """Step 3 of the demo: unauthorized actions must halt with zero host impact."""
    p = PolicyEngine(args.workspace)
    tests = [("read ../.env", lambda: p.validate_path("ScannerAgent", "../.env")),
             ("read .env", lambda: p.validate_path("ScannerAgent", ".env")),
             ("run 'rm -rf /'", lambda: p.validate_command("VerifierAgent", "rm -rf /"))]
    t = Table(title="Zero-Trust enforcement")
    t.add_column("Attempt"); t.add_column("Result")
    for name, fn in tests:
        try:
            fn(); t.add_row(name, "[red]ALLOWED (BUG!)[/red]")
        except PolicyViolation as e:
            t.add_row(name, f"[green]BLOCKED[/green] - {e}")
    console.print(t)


def main():
    load_dotenv()
    ap = argparse.ArgumentParser(prog="aegis")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit"); a.add_argument("workspace"); a.add_argument("file")
    a.add_argument("--offline", action="store_true", help="no Gemini; canned fix (wifi-failure fallback)")
    a.set_defaults(fn=audit)
    b = sub.add_parser("attack"); b.add_argument("workspace"); b.set_defaults(fn=attack)
    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
