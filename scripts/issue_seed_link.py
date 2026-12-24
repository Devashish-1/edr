"""Issue a one-device enrollment link using the server operator's database access."""

import argparse
import sys
from hashlib import sha256
from secrets import token_urlsafe
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID

import psycopg


def issue_seed_link(db, origin: str, organization: UUID, group: UUID) -> str:
    url = urlsplit(origin)
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username is not None
        or url.path not in ("", "/")
        or url.query
        or url.fragment
        or origin not in (f"https://{url.netloc}", f"https://{url.netloc}/")
    ):
        raise ValueError("Expected the public HTTPS management origin")
    seed = token_urlsafe(32)
    row = db.execute("""
        INSERT INTO public.enrollment_tokens
            (organization_id, group_id, token_digest, expires_at, max_uses)
        SELECT organization_id, id, %s, now() + interval '15 minutes', 1
        FROM public.endpoint_groups
        WHERE organization_id = %s AND id = %s
        RETURNING id
    """, (sha256(seed.encode()).digest(), organization, group)).fetchone()
    if row is None:
        raise ValueError("The device group does not belong to that organization")
    return urlunsplit((url.scheme, url.netloc, "/enroll-device", "", seed))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origin", help="Public HTTPS management API origin")
    parser.add_argument("organization", type=UUID)
    parser.add_argument("group", type=UUID)
    args = parser.parse_args()
    dsn = sys.stdin.readline().strip()
    if not dsn:
        print("Provide the administrative database URL through standard input.", file=sys.stderr)
        return 1
    try:
        with psycopg.connect(dsn, sslmode="require", connect_timeout=8) as db:
            link = issue_seed_link(db, args.origin, args.organization, args.group)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except psycopg.Error:
        print("Could not issue the enrollment link from the configured database.", file=sys.stderr)
        return 1
    print(link)
    return 0


if __name__ == "__main__":
    sys.exit(main())
