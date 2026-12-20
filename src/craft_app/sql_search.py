"""SQL Server projection and the short, two-database admission phase."""

from hashlib import sha256
import json
import re
import time
import unicodedata
from uuid import uuid4

from .authority import identifier


SQL_NOW = "CONVERT(float,DATEDIFF_BIG(microsecond,'19700101',SYSUTCDATETIME()))/1000000.0"

# The unique store marker disambiguates same-named databases on other instances.
# An index key is never recycled, including when a revision reuses an anchor.
SCHEMA = """
IF OBJECT_ID(N'dbo.craft_search_state', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.craft_search_state (
        singleton tinyint PRIMARY KEY CHECK(singleton=1),
        store_id uniqueidentifier NOT NULL,
        generation bigint NOT NULL
    );
    INSERT dbo.craft_search_state SELECT 1, NEWID(), 0;
    CREATE TABLE dbo.craft_passages (
        id bigint IDENTITY CONSTRAINT craft_passage_id PRIMARY KEY,
        fingerprint char(64) NOT NULL,
        document nvarchar(400) COLLATE Latin1_General_100_BIN2 NOT NULL,
        revision nvarchar(128) COLLATE Latin1_General_100_BIN2 NOT NULL,
        anchor nvarchar(256) COLLATE Latin1_General_100_BIN2 NOT NULL UNIQUE,
        page int NOT NULL,
        filename nvarchar(max) NOT NULL,
        profile nvarchar(128) COLLATE Latin1_General_100_BIN2 NOT NULL,
        space nvarchar(256) COLLATE Latin1_General_100_BIN2 NOT NULL,
        embedding vector(384) NOT NULL,
        phrase nvarchar(max) COLLATE Latin1_General_100_BIN2 NOT NULL,
        passage nvarchar(max) NOT NULL,
        evidence nvarchar(max) NOT NULL,
        marker nvarchar(32) NOT NULL DEFAULT N'craftprojectionready'
    );
    CREATE INDEX craft_passage_source ON dbo.craft_passages(document);
END;
SELECT DB_NAME(), CONVERT(varchar(36),store_id) FROM dbo.craft_search_state WHERE singleton=1;
"""


def _normalized(text):
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def phrase(text):
    """Mark legal word boundaries outside the literal string for binary matching."""
    if any(c in text for c in "\x00\x01\x02\x03"):
        raise ValueError("Invalid evidence text")
    return "".join(("\x01" if i == 0 or not re.match(r"\w", text[i-1]) else "")
                   + char + ("\x02" if i+1 == len(text) or not re.match(r"\w", text[i+1]) else "")
                   for i, char in enumerate(text))


def needle(query):
    key = phrase(_normalized(query))
    if not key or len(key.encode("utf-16-le")) > 8000:
        raise ValueError("Invalid search text")
    return key


def words(query):
    # Quote a literal word sequence. No caller-supplied full-text expression.
    return " ".join(re.findall(r"[^\W_]+", query, flags=re.UNICODE))


def _bounded(value, limit):
    if len(identifier(value).encode("utf-16-le")) > 2 * limit:
        raise ValueError("Identifier exceeds projection limit")
    return value


def project(cursor, generation, state):
    """Publish the projection in the same transaction as the catalog payload."""
    rows = []
    items = state.get("items")
    if isinstance(items, dict):
        for label, item in items.items():
            if item.get("online") is not True or label in state.get("deleted", ()):
                continue
            for page in item.get("pages", ()):
                blocks = " ".join(_normalized(x) for x in page["blocks"])
                key = "\x03".join(phrase(x) for x in blocks.split("  "))
                row = dict(document=_bounded(label, 400), filename=item["file"],
                           revision=_bounded(item["revision"], 128), page=page["page"],
                           anchor=_bounded(page["anchor"], 256), profile=_bounded(item["profile"], 128),
                           space=_bounded(page["embedding"]["profile"], 256),
                           embedding=page["embedding"]["vector"], evidence=page["evidence"],
                           passage=page["text"], phrase=key)
                row["fingerprint"] = sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
                rows.append(row)
    cursor.execute(PROJECT, (json.dumps(rows, ensure_ascii=False, allow_nan=False,
                                        separators=(",", ":")), generation))


PROJECT = """
        DECLARE @rows nvarchar(max) = %s;
        DELETE p FROM dbo.craft_passages p WHERE NOT EXISTS (
            SELECT 1 FROM OPENJSON(@rows) WITH (fingerprint char(64)) x
            WHERE x.fingerprint = p.fingerprint
        );
        INSERT dbo.craft_passages(fingerprint,document,revision,anchor,page,filename,profile,
                                  space,embedding,phrase,passage,evidence)
        SELECT fingerprint,document,revision,anchor,page,filename,profile,space,CAST(embedding AS vector(384)),
               phrase,passage,evidence
        FROM OPENJSON(@rows) WITH (
            fingerprint char(64), document nvarchar(400), revision nvarchar(128),
            anchor nvarchar(256), page int, filename nvarchar(max), profile nvarchar(128),
            space nvarchar(256), embedding nvarchar(max) AS JSON, phrase nvarchar(max),
            passage nvarchar(max), evidence nvarchar(max)
        ) x WHERE NOT EXISTS (SELECT 1 FROM dbo.craft_passages p WHERE p.fingerprint=x.fingerprint);
        UPDATE dbo.craft_search_state SET generation=%s WHERE singleton=1;
        """


_READY = """
    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM sys.fulltext_indexes
        WHERE object_id=OBJECT_ID('dbo.craft_passages') AND is_enabled=1 AND has_crawl_completed=1
          AND change_tracking_state_desc='AUTO'
    ) AND OBJECTPROPERTYEX(OBJECT_ID('dbo.craft_passages'),'TableFulltextPendingChanges')=0
      AND OBJECTPROPERTYEX(OBJECT_ID('dbo.craft_passages'),'TableFulltextPopulateStatus')=0
      AND OBJECTPROPERTYEX(OBJECT_ID('dbo.craft_passages'),'TableFulltextFailCount')=0
    THEN 1 ELSE 0 END;
"""


def _ready(cursor):
    cursor.execute(_READY)
    return cursor.fetchone()[0] == 1


def ensure_fulltext(cursor):
    """Run outside a user transaction. Never substitute another search mode."""
    cursor.execute("SELECT FULLTEXTSERVICEPROPERTY('IsFullTextInstalled')")
    if cursor.fetchone()[0] != 1:
        raise RuntimeError("SQL Server Full-Text Search is required for hybrid search")
    if _ready(cursor):
        return
    cursor.execute("""
        DECLARE @result int;
        EXEC @result = sys.sp_getapplock @Resource=N'craft_search_init', @LockMode='Exclusive',
            @LockOwner='Session', @LockTimeout=10000;
        IF @result < 0 THROW 51000, 'Search initialization lock failed', 1;
    """)
    try:
        cursor.execute("""
            IF NOT EXISTS (SELECT 1 FROM sys.fulltext_catalogs WHERE name='craft_text')
                CREATE FULLTEXT CATALOG craft_text;
        """)
        cursor.execute("""
            IF NOT EXISTS (SELECT 1 FROM sys.fulltext_indexes
                           WHERE object_id=OBJECT_ID('dbo.craft_passages'))
                CREATE FULLTEXT INDEX ON dbo.craft_passages(evidence LANGUAGE 0,marker LANGUAGE 0)
                    KEY INDEX craft_passage_id ON craft_text WITH CHANGE_TRACKING AUTO, STOPLIST=OFF;
        """)
    finally:
        cursor.execute("""EXEC sys.sp_releaseapplock @Resource=N'craft_search_init',
                          @LockOwner='Session';""")
    end = time.monotonic() + 30
    while not _ready(cursor):
        if time.monotonic() >= end:
            raise RuntimeError("Full-text index is not ready")
        time.sleep(0.1)


def _database(name):
    if not name or "%" in name:
        raise ValueError("Invalid database name")
    return "[" + name.replace("]", "]]") + "]"


_ADMIT = """
DECLARE @actor nvarchar(400)=%s, @instant float=%s, @policy nvarchar(max),
        @direct nvarchar(max), @memberships nvarchar(max), @denied nvarchar(max),
        @validity nvarchar(max), @retired nvarchar(max), @since float, @until float;
SELECT @policy=payload FROM {authority}.dbo.craft_metadata WHERE singleton=1;
DECLARE @entries TABLE (section nvarchar(32) COLLATE Latin1_General_100_BIN2,
                        bytes int, kind int, contents nvarchar(max));
INSERT @entries
SELECT f.[key],DATALENGTH(e.[key]),e.type,e.value
FROM OPENJSON(@policy) f
CROSS APPLY OPENJSON(CASE WHEN f.type=5 THEN f.value END) e
WHERE f.[key] IN ('grants','memberships','denied','validity')
  AND e.[key] COLLATE Latin1_General_100_BIN2 = @actor;
IF EXISTS(SELECT 1 FROM @entries WHERE kind<>4 OR bytes<>DATALENGTH(@actor))
   OR EXISTS(SELECT 1 FROM @entries GROUP BY section HAVING COUNT(*)>1)
    THROW 51001, 'Ambiguous actor', 1;
SELECT @direct=contents FROM @entries WHERE section='grants';
SELECT @memberships=contents FROM @entries WHERE section='memberships';
SELECT @denied=contents FROM @entries WHERE section='denied';
SELECT @validity=contents FROM @entries WHERE section='validity';
SET @retired=JSON_QUERY(@policy,'$.retired');
IF @direct IS NULL OR @retired IS NULL OR JSON_VALUE(@policy,'$.issuer') IS NULL
   OR NOT EXISTS(SELECT 1 FROM OPENJSON(@policy) WHERE [key]='revision' AND type=2)
   OR EXISTS(SELECT 1 FROM OPENJSON(@policy)
             WHERE ([key] IN ('memberships','denied','validity','groups','grants') AND type<>5)
                OR ([key]='retired' AND type<>4))
    THROW 51001, 'Invalid policy', 1;

IF @validity IS NOT NULL
BEGIN
    IF (SELECT COUNT(*) FROM OPENJSON(@validity)) <> 2
       OR EXISTS(SELECT 1 FROM OPENJSON(@validity) WHERE type NOT IN (0,2))
        THROW 51001, 'Invalid interval', 1;
    SET @since=CONVERT(float,JSON_VALUE(@validity,'$[0]'));
    SET @until=CONVERT(float,JSON_VALUE(@validity,'$[1]'));
    IF @since >= @until THROW 51001, 'Invalid window', 1;
END;

DECLARE @groups TABLE (entries nvarchar(max) NULL);
INSERT @groups SELECT g.value FROM OPENJSON(@memberships) m
LEFT JOIN OPENJSON(@policy,'$.groups') g ON g.[key]=m.value COLLATE Latin1_General_100_BIN2
    AND DATALENGTH(g.[key])=DATALENGTH(m.value) AND m.type=1 AND g.type=4;
IF EXISTS(SELECT 1 FROM @groups WHERE entries IS NULL)
    THROW 51001, 'Unknown membership', 1;

DECLARE @decisions TABLE (
    document nvarchar(max) COLLATE Latin1_General_100_BIN2, kind int, granted tinyint
);
INSERT @decisions
SELECT value,type,1 FROM OPENJSON(@direct)
UNION ALL SELECT value,type,1 FROM @groups CROSS APPLY OPENJSON(entries)
UNION ALL SELECT value,type,0 FROM OPENJSON(@denied)
UNION ALL SELECT value,type,0 FROM OPENJSON(@retired);
IF EXISTS (SELECT 1 FROM @decisions WHERE kind<>1 OR DATALENGTH(document) NOT BETWEEN 2 AND 800
           OR DATALENGTH(document)<>DATALENGTH(TRIM(document)))
    THROW 51001, 'Invalid document', 1;
CREATE TABLE #Allowed (
    document nvarchar(400) COLLATE Latin1_General_100_BIN2 PRIMARY KEY
);
INSERT #Allowed
SELECT document FROM @decisions
WHERE (@since IS NULL OR @since<=@instant) AND (@until IS NULL OR @instant<@until)
GROUP BY document HAVING MIN(granted)=1;
{selection}
SELECT JSON_VALUE(@policy,'$.issuer'), CONVERT(bigint,JSON_VALUE(@policy,'$.revision'));
"""

_PAGES = """
SELECT p.id,p.document,p.revision,p.anchor,p.page,p.filename,p.profile,p.space,p.embedding,
       p.phrase,p.passage,p.evidence,CONVERT(bit,0) AS lexical
INTO #Pages
FROM #Allowed a JOIN dbo.craft_passages p ON p.document=a.document;
CREATE UNIQUE CLUSTERED INDEX by_anchor ON #Pages(anchor);
"""

# Only the trusted knowledge adapter can check a separately reviewed release.
# It needs an origin revision, never the original's text or embedding.
_ORIGINS = """
SELECT item.[key] AS document, src.revision, src.filename,
       CONVERT(bit,CASE WHEN a.document IS NULL THEN 0 ELSE 1 END) AS readable
INTO #Origins
FROM dbo.craft_metadata m
CROSS APPLY OPENJSON(m.payload,'$.items') item
CROSS APPLY OPENJSON(item.value) WITH
    (revision nvarchar(max), filename nvarchar(max) '$.file') src
LEFT JOIN #Allowed a ON a.document=item.[key] COLLATE Latin1_General_100_BIN2
    AND DATALENGTH(a.document)=DATALENGTH(item.[key])
WHERE m.singleton=1 AND EXISTS (
    SELECT 1 FROM OPENJSON(item.value) status
    WHERE status.[key]='online' AND status.type=3 AND status.value='true')
AND NOT EXISTS (SELECT 1 FROM OPENJSON(@retired) r
                WHERE r.value COLLATE Latin1_General_100_BIN2=item.[key])
AND NOT EXISTS (SELECT 1 FROM OPENJSON(m.payload,'$.deleted') d
                WHERE d.value COLLATE Latin1_General_100_BIN2=item.[key]);
"""


def _bind(cursor, auth, catalog, ticket, proof):
    cursor.execute(f"""
        SET NOCOUNT ON;
        SET XACT_ABORT ON;
        SET LOCK_TIMEOUT 10000;
        BEGIN TRANSACTION;
        USE {_database(auth._database)};
        IF ISNULL(APPLOCK_TEST('public',%s,'Shared','Transaction'),1)<>0 OR NOT EXISTS (
            SELECT 1 FROM dbo.craft_search_state WITH(HOLDLOCK)
            WHERE singleton=1 AND store_id=CONVERT(uniqueidentifier,%s)
        ) THROW 51001, 'Unconfirmed authority', 1;
        DECLARE @ticket nvarchar(max);
        SELECT @ticket=JSON_QUERY(payload,%s) FROM dbo.craft_metadata WITH(UPDLOCK,HOLDLOCK)
        WHERE singleton=1;
        USE {_database(catalog._database)};
        IF NOT EXISTS (SELECT 1 FROM dbo.craft_metadata m WITH(HOLDLOCK)
                       JOIN dbo.craft_search_state s WITH(HOLDLOCK)
                       ON m.singleton=s.singleton AND m.generation=s.generation
                       WHERE m.singleton=1 AND s.store_id=CONVERT(uniqueidentifier,%s))
            THROW 51001, 'Unconfirmed catalog generation', 1;
        SELECT @ticket,{SQL_NOW};
    """, (proof, auth._identity, ticket, catalog._identity))
    return cursor.fetchone()


def admit(cursor, catalog, authority, token, clock, query, fulltext, action):
    """Lock both generations, touch the session and copy matching revisions once."""
    if catalog._identity == authority._identity:
        raise PermissionError("Separate stores required")
    if fulltext:
        ensure_fulltext(cursor)
    ticket = '$.sessions."' + sha256(token.encode()).hexdigest() + '"'
    proof = "request-" + uuid4().hex
    witness = authority._connect()
    try:
        witness.autocommit(True)
        with witness.cursor() as other:
            other.execute("""
                DECLARE @result int;
                EXEC @result=sys.sp_getapplock @Resource=%s, @LockMode='Exclusive',
                    @LockOwner='Session', @LockTimeout=0;
                SELECT @result;
            """, (proof,))
            if other.fetchone()[0] < 0:
                raise PermissionError()
            try:
                raw, cutoff = _bind(cursor, authority, catalog, ticket, proof)
            finally:
                other.execute("""EXEC sys.sp_releaseapplock @Resource=%s,@LockOwner='Session'""",
                              (proof,))
    finally:
        witness.close()
    now = cutoff if clock is None else clock()
    try:
        session = json.loads(raw)
        actor = _bounded(session["actor"], 400)
        if (any(type(session[field]) not in (float, int) for field in ("last", "start"))
                or not (0 <= now-session["last"] < 900 and 0 <= now-session["start"] < 28800)):
            raise PermissionError()
    except (ValueError, KeyError, TypeError):
        raise PermissionError() from None
    auth = _database(authority._database)
    selection = _ORIGINS if action == "knowledge" else _PAGES
    cursor.execute(_ADMIT.format(authority=auth, selection=selection), (actor, now))
    issuer, revision = cursor.fetchone()
    if not issuer or type(revision) is not int or revision < 1:
        raise PermissionError()
    if now - session["last"] > 1:
        session["last"] = now
        cursor.execute(f"""
            UPDATE {auth}.dbo.craft_metadata
            SET generation=generation+1, payload=JSON_MODIFY(payload,%s,JSON_QUERY(%s))
            WHERE singleton=1;
        """, (ticket, json.dumps(session, sort_keys=True, ensure_ascii=False, separators=(",", ":"))))
    if fulltext:
        if not _ready(cursor):
            raise RuntimeError("Full-text projection is changing. Start a new request.")
        # A global ready flag alone cannot prove that a recently changed row
        # is searchable. IDs belong to immutable projection versions.
        cursor.execute("""
            SELECT TOP (1) 1 FROM #Pages p WHERE NOT EXISTS (
                SELECT 1 FROM CONTAINSTABLE(dbo.craft_passages, marker, '"craftprojectionready"') f
                WHERE f.[KEY]=p.id
            );
        """)
        if cursor.fetchone():
            raise RuntimeError("Full-text projection is incomplete")
        terms = words(query)
        if terms:
            cursor.execute("""
                DECLARE @terms nvarchar(4000)=%s;
                UPDATE p SET lexical=1 FROM #Pages p
                JOIN CONTAINSTABLE(dbo.craft_passages,evidence,@terms) f ON f.[KEY]=p.id;
            """, ('"' + terms + '"',))
    cursor.execute("COMMIT TRANSACTION; SELECT @@TRANCOUNT;")
    if cursor.fetchone()[0]:
        raise RuntimeError("Unexpected transaction state")
    return actor, issuer, revision, now
