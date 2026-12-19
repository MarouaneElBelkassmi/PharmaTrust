"""LOCAL DEMO TOOL: reactivate a suspended person without the sec_admin screen.

    python scripts/reactivate_subject.py <subject_id> [--forget-attack-history]

Why it exists: the browser UI has no "reactivate" button; the API route exists
(POST /subjects/{id}/reactivate, role sec_admin) but needs a signed session. On a LOCAL TEST
SETUP this script does the same state change through the application's own services, so the
normal hooks run: the transition is written to the audit log (actor "local-admin"), the
certificate goes back to valid, and the biometric lock is lifted.

--forget-attack-history also deletes the "last attack check failure" mark. Without it, ANOTHER
failed attack check within 24 hours suspends the person again at once.

This bypasses the sec_admin authentication. Never use it on a real deployment.
Run it from the project root with the server STOPPED, in the same virtual environment.
"""

import argparse
import os
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("subject_id")
    parser.add_argument("--forget-attack-history", action="store_true")
    args = parser.parse_args()
    os.chdir(ROOT)

    from run_dev import dev_environment  # the same defaults as the dev server

    os.environ.update(dev_environment(dict(os.environ)))

    from app.config import Settings
    from app.contracts.common import LifecycleState
    from app.services import build_services

    services = build_services(Settings())
    before = services.identity.get(args.subject_id)
    print(f"before: {before.state.value}")
    if before.state != LifecycleState.SUSPENDED:
        raise SystemExit("this person is not suspended: nothing to do")
    after = services.identity.transition(
        args.subject_id,
        LifecycleState.ACTIVE,
        actor="local-admin",
        reason="manual reactivation after a false attack alert (local demo)",
    )
    print(f"after:  {after.state.value} (certificate restored, biometric lock lifted)")

    if args.forget_attack_history:
        url = os.environ["PHARMATRUST_STATE_DB_URL"]
        if not url.startswith("sqlite:///"):
            raise SystemExit("--forget-attack-history only supports the sqlite state database")
        with sqlite3.connect(url.removeprefix("sqlite:///")) as db:
            db.execute("delete from attempt_marks where subject = ?", (args.subject_id,))
        print("attack history cleared for this person")


if __name__ == "__main__":
    main()
