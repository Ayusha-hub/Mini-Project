from datetime import datetime, timedelta, timezone

from bankcloud.database.models import SecurityEvent
from bankcloud.database.session import SessionLocal


def simulate_brute_force(
    account_id: str = "TEST-ACC-002",
    attempts: int = 5,
):
    db = SessionLocal()

    try:
        now = datetime.now(timezone.utc)

        for i in range(attempts):
            event = SecurityEvent(
                event_type="login_failed",
                source="banking_auth_service",
                severity="medium",
                description="Simulated failed banking login attempt.",
                event_data={
                    "account_id": account_id,
                    "source_ip": "192.0.2.50",
                    "attempt_number": i + 1,
                    "simulation": True,
                },
                occurred_at=now - timedelta(seconds=i * 10),
                received_at=datetime.now(timezone.utc),
            )

            db.add(event)

        db.commit()

        print(f"Generated {attempts} failed login events.")
        print(f"Target account: {account_id}")

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


if __name__ == "__main__":
    simulate_brute_force()
