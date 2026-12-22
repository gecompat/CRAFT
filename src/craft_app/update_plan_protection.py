"""Verify current protection against an independently administered SQL record."""

from contextlib import closing, contextmanager
from hashlib import sha256
from uuid import UUID

from .service import _authority
from .store import _encode
from .update_plan import PlanError


def _identity(value):
    identity = UUID(value)
    if not identity.int:
        raise ValueError("A nonempty protection identity is required.")
    return str(identity)


def _record(policy):
    durable = _authority(policy)
    return (_identity(durable["issuer"]), durable["revision"],
            sha256(_encode(durable)).hexdigest())


class SqlProtectionEvidence:
    """Pin independent protection receipts using a dedicated read connection."""

    def __init__(self, connect, *, database, evidence_id):
        self.connect = connect
        self.database = database
        self.evidence_id = _identity(evidence_id)

    @contextmanager
    def _transaction(self, connect):
        with closing(connect()) as db, db.cursor() as cursor:
            db.autocommit(False)
            try:
                cursor.execute("SELECT DB_NAME();")
                if cursor.fetchone() != (self.database,):
                    raise PlanError("The protection database is not the configured database.")
                yield cursor
                db.commit()
            except BaseException:
                db.rollback()
                raise

    def initialize(self, setup):
        """Provision the confirmed identity in a new, empty operator database."""
        with self._transaction(setup) as cursor:
            cursor.execute("SELECT COUNT(*) FROM sys.tables;")
            if cursor.fetchone() != (0,):
                raise PlanError("Initialize protection evidence in a dedicated empty database.")
            cursor.execute("""
                CREATE TABLE dbo.craft_protection_identity (
                    singleton tinyint PRIMARY KEY CHECK (singleton=1),
                    evidence_id uniqueidentifier NOT NULL
                );
                CREATE TABLE dbo.craft_protection_receipts (
                    authority uniqueidentifier PRIMARY KEY,
                    issuer uniqueidentifier NOT NULL,
                    revision bigint NOT NULL CHECK (revision>0),
                    policy_digest char(64) NOT NULL
                );
            """)
            cursor.execute("INSERT INTO dbo.craft_protection_identity VALUES (1,%s);",
                           (self.evidence_id,))

    def _bind(self, cursor):
        cursor.execute("SELECT CONVERT(varchar(36), evidence_id) "
                       "FROM dbo.craft_protection_identity WITH (HOLDLOCK) WHERE singleton=1;")
        observed = cursor.fetchone()
        if not observed or observed[0].lower() != self.evidence_id:
            raise PlanError("The independent protection database identity changed.")

    @staticmethod
    def _receipt(cursor, authority, *, writing=False):
        hint = "UPDLOCK,HOLDLOCK" if writing else "HOLDLOCK"
        cursor.execute("SELECT CONVERT(varchar(36), issuer),revision,policy_digest "
                       f"FROM dbo.craft_protection_receipts WITH ({hint}) WHERE authority=%s;",
                       (authority,))
        row = cursor.fetchone()
        return (row[0].lower(), row[1], row[2]) if row else None

    def confirm(self, writer, authority, policy):
        """Publish a reviewed durable policy with separate operator credentials."""
        authority = _identity(authority)
        expected = _record(policy)
        with self._transaction(writer) as cursor:
            self._bind(cursor)
            prior = self._receipt(cursor, authority, writing=True)
            if prior == expected:
                return
            if prior and (prior[0] != expected[0] or prior[1] >= expected[1]):
                raise PlanError("The independent protection history cannot be replaced or rewound.")
            if prior:
                cursor.execute("UPDATE dbo.craft_protection_receipts "
                               "SET issuer=%s,revision=%s,policy_digest=%s WHERE authority=%s;",
                               (*expected, authority))
            else:
                cursor.execute("INSERT INTO dbo.craft_protection_receipts "
                               "(issuer,revision,policy_digest,authority) VALUES (%s,%s,%s,%s);",
                               (*expected, authority))

    @contextmanager
    def pin(self, authority, policy, *, catalog):
        if (self.database.casefold() in (authority._database.casefold(), catalog._database.casefold())
                or self.evidence_id in (authority._identity, catalog._identity)):
            raise PlanError("Use a protection database independent of both managed SQL stores.")
        expected = _record(policy)
        with self._transaction(self.connect) as cursor:
            self._bind(cursor)
            yield self._receipt(cursor, authority._identity) == expected
