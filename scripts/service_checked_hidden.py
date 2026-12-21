"""GUI-subsystem entry point for the existing Windows service audit."""
from pathlib import Path
import sys
import traceback


def main():
    log = Path(__file__).resolve().parents[1] / 'data' / 'service_runs' / 'launcher.log'
    log.parent.mkdir(parents=True, exist_ok=True)
    # pythonw.exe has no console streams. Keep diagnostics local and bounded.
    if log.exists() and log.stat().st_size > 2_000_000:
        log.replace(log.with_suffix('.old.log'))
    with log.open('a', encoding='utf-8', buffering=1) as stream:
        sys.stdout = sys.stderr = stream
        try:
            from service_checked import main as audit_main
            return audit_main()
        except Exception:
            traceback.print_exc()
            return 1


if __name__ == '__main__':
    raise SystemExit(main())
