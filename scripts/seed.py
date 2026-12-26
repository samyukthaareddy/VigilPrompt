"""Load the synthetic demo data and write one API key per demo user to var/dev-keys.json.

Run after `alembic upgrade head`. The key file is git-ignored. Running this again replaces the
keys, because only their hashes are stored and the old values cannot be read back.
"""

import json
import sys

from sqlalchemy import update

from app.config.settings import ROOT, get_settings
from app.database.seed import USERS, seed
from app.database.session import Database
from app.models.tables import ApiKey
from app.security.auth import Authenticator


def main() -> None:
    settings = get_settings()
    if settings.environment == "production":
        sys.exit("Refusing to load demo users into a production environment")
    db = Database(settings.database_url)
    created = seed(db)
    auth = Authenticator(db, settings.secret)
    ids = [user[0] for user in USERS]
    with db.session() as session:
        session.execute(update(ApiKey).where(ApiKey.user_id.in_(ids)).values(revoked=True))
    path = ROOT / "var" / "dev-keys.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps({user: auth.issue_key(user) for user in ids}, indent=2), "utf-8")
    print("Demo data loaded." if created else "Demo data was already there.")
    print(f"API keys written to {path}")


if __name__ == "__main__":
    main()
