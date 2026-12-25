"""Request-local SQL retrieval and a deterministic in-memory test adapter."""

from contextlib import contextmanager
from contextvars import ContextVar
from hashlib import sha256
import json
import math
import time
from uuid import uuid4

from .authority import resolve_session
from .sql_search import _database, admit, needle, words
from .store import _decode, _encode

_LIMIT = 100
_current = ContextVar("search_request", default=None)

PROFILES = {"A": "e5-small-fd1525a9:prefix-v1:mean:384:cos:v1",
            "B": "e5-small-fd1525a9:prefix-v1:mean:384:cos:reverse-v1"}
# B reverses the coordinates of the same E5 embeddings, preserving cosine.
_MIN_SEMANTIC_COSINE = 0.81
_CALIBRATED_COSINE = {PROFILES["A"]: _MIN_SEMANTIC_COSINE, PROFILES["B"]: _MIN_SEMANTIC_COSINE}


def _vector(value):
    vector = value["vector"]
    if (len(vector) != 384 or any(not math.isfinite(x) for x in vector)
            or not any(vector)):
        raise ValueError("Invalid embedding")
    return vector


def _cosine(left, right):
    dot = sum(x*y for x, y in zip(left, right))
    return dot / math.sqrt(sum(x*x for x in left) * sum(y*y for y in right))


class Request:
    """A private, single-context read. A new action needs a new request."""

    def __init__(self, action, query, fulltext):
        self.request_id = uuid4().hex
        self._active = True
        self._action = action
        self._query = query
        self._fulltext = fulltext
        self._issued = set()
        self._spaces = {}

    def _check(self, action):
        if not self._active or _current.get() is not self or self._action != action:
            raise PermissionError("Request unavailable")

    @property
    def profiles(self):
        self._check("search")
        return frozenset(self._spaces)

    def _remember(self, ranking):
        self._issued.update(ranking)
        return ranking

    def _selection(self, anchors):
        self._check("search")
        if not set(anchors) <= self._issued:
            raise PermissionError()

    def _semantic_query(self, profile, question):
        self._check("search")
        expected = PROFILES.get(profile)
        minimum = _CALIBRATED_COSINE.get(expected)
        if minimum is None or question["profile"] != expected or self._spaces.get(profile) != {expected}:
            raise ValueError("Incompatible embeddings")
        return _vector(question), minimum

    def close(self):
        self._active = False
        self._issued.clear()
        self._spaces.clear()
        self.actor = self.issuer = self.revision = self.cutoff = None


class MemoryRequest(Request):
    def bind(self, catalog, authority, token, clock):
        with authority._lock, catalog._lock:
            version, data = authority._row
            state = _decode(data)
            now = time.time() if clock is None else clock()
            self.actor, labels, self.issuer, self.revision = resolve_session(state, token, now)
            self.cutoff = now
            session = state["sessions"][sha256(token.encode()).hexdigest()]
            if now - session["last"] > 1:
                session["last"] = now
                authority._row = (version + 1, _encode(state))
            snapshot = _decode(catalog._row[1])
        self.pages = {}
        self.origins = {}
        for label, item in snapshot.get("items", {}).items():
            if item.get("online") is not True or label in snapshot.get("deleted", ()):
                continue
            if self._action == "knowledge":
                if label not in state["retired"]:
                    self.origins[label, item["revision"]] = (item["file"], label in labels)
                continue
            if label not in labels:
                continue
            for page in item.get("pages", ()):
                anchor = page["anchor"]
                if anchor in self.pages:
                    raise ValueError("Ambiguous page")
                self.pages[anchor] = (label, item, page)
                self._spaces.setdefault(item["profile"], set()).add(page["embedding"]["profile"])

    def exact(self):
        from craft_shared.documents import contains_phrase
        self._check("search")
        return self._remember(sorted(a for a, (_, _, p) in self.pages.items()
                                     if contains_phrase(p["blocks"], self._query))[:_LIMIT])

    def fulltext(self):
        self._check("search")
        if not self._fulltext:
            raise PermissionError()
        term = words(self._query).casefold()
        return self._remember(sorted(a for a, (_, _, p) in self.pages.items() if term and
                                     f" {term} " in f" {words(p['evidence']).casefold()} ")[:_LIMIT])

    def semantic(self, profile, question):
        vector, minimum = self._semantic_query(profile, question)
        scores = ((_cosine(vector, _vector(p["embedding"])), a)
                  for a, (_, item, p) in self.pages.items() if item["profile"] == profile)
        relevant = sorted((entry for entry in scores if entry[0] >= minimum), reverse=True)
        return self._remember([anchor for _, anchor in relevant[:_LIMIT]])

    def _page(self, anchor):
        if anchor not in self.pages:
            raise PermissionError()
        label, item, page = self.pages[anchor]
        return dict(document=label, revision=item["revision"], anchor=anchor,
                    page=page["page"], text=page["evidence"], passage=page["text"], file=item["file"])

    def details(self, anchors):
        self._selection(anchors)
        return [self._page(a) for a in anchors]

    def open(self, anchor):
        self._check("open")
        return self._page(anchor)

    def source(self, label, revision, *, independent=False):
        self._check("knowledge")
        filename, allowed = self.origins.get((label, revision), (None, False))
        return filename if allowed or independent is True else None

    def close(self):
        super().close()
        self.pages = {}
        self.origins = {}


SEMANTIC = """
    DECLARE @query vector(384)=CAST(%s AS vector(384));
    SELECT TOP (100) anchor FROM #Pages
    CROSS APPLY (VALUES (VECTOR_DISTANCE('cosine',embedding,@query))) d(distance)
    WHERE profile=%s AND space=%s AND d.distance<=%s
    ORDER BY d.distance,anchor DESC;
"""


class SqlRequest(Request):
    def bind(self, cursor, catalog, authority, token, clock):
        self.cursor = cursor
        self.actor, self.issuer, self.revision, self.cutoff = admit(
            cursor, catalog, authority, token, clock, self._query, self._fulltext, self._action)
        cursor.execute("CREATE TABLE #Binding(id char(32) PRIMARY KEY); "
                       "INSERT #Binding VALUES (%s);", (self.request_id,))
        if self._action == "search":
            for profile, space in self._rows("SELECT DISTINCT profile,space FROM #Pages"):
                self._spaces.setdefault(profile, set()).add(space)

    def _rows(self, statement, params=()):
        self._check(self._action)
        self.cursor.execute("""
            IF NOT EXISTS (SELECT 1 FROM #Binding WHERE id=%s)
                THROW 51001, 'Request unavailable', 1;
        """ + statement, (self.request_id, *params))
        return self.cursor.fetchall()

    def transaction_count(self):
        return self._rows("SELECT @@TRANCOUNT")[0][0]

    def exact(self):
        self._check("search")
        rows = self._rows("""
            SELECT TOP (100) anchor FROM #Pages
            WHERE CHARINDEX(%s,phrase COLLATE Latin1_General_100_BIN2)>0 ORDER BY anchor;
        """, (needle(self._query),))
        return self._remember([row[0] for row in rows])

    def fulltext(self):
        self._check("search")
        if not self._fulltext:
            raise PermissionError()
        return self._remember([a for a, in self._rows("""
            SELECT TOP (100) anchor FROM #Pages WHERE lexical=1 ORDER BY anchor;
        """)])

    def semantic(self, profile, question):
        vector, minimum = self._semantic_query(profile, question)
        rows = self._rows(SEMANTIC, (json.dumps(vector, allow_nan=False), profile,
                                    question["profile"], 1 - minimum))
        return self._remember([row[0] for row in rows])

    def _pages(self, anchors):
        rows = self._rows("""
            SELECT document,revision,page,evidence,anchor,filename,passage FROM #Pages p
            JOIN OPENJSON(%s) requested ON requested.value COLLATE Latin1_General_100_BIN2=p.anchor
            AND DATALENGTH(requested.value)=DATALENGTH(p.anchor)
            ORDER BY CONVERT(int,requested.[key]);
        """, (json.dumps(anchors),))
        if len(rows) != len(anchors):
            raise PermissionError()
        fields = ("document", "revision", "page", "text", "anchor", "file", "passage")
        return [dict(zip(fields, row)) for row in rows]

    def open(self, anchor):
        self._check("open")
        return self._pages([anchor])[0]

    def details(self, anchors):
        self._selection(anchors)
        return self._pages(anchors)

    def source(self, label, revision, *, independent=False):
        """Internal origin verification only. Never return filenames to clients."""
        self._check("knowledge")
        rows = self._rows("""
            DECLARE @label nvarchar(max)=%s, @revision nvarchar(max)=%s;
            SELECT filename FROM #Origins WHERE document COLLATE Latin1_General_100_BIN2=@label
              AND DATALENGTH(document)=DATALENGTH(@label)
              AND revision COLLATE Latin1_General_100_BIN2=@revision
              AND DATALENGTH(revision)=DATALENGTH(@revision)
              AND (readable=1 OR %s=1);
        """, (label, revision, int(independent is True)))
        return rows[0][0] if len(rows) == 1 else None


_CLEAN = """
IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
DROP TABLE IF EXISTS #Binding, #Pages, #Allowed, #Origins;
SET NOCOUNT OFF;
SET XACT_ABORT OFF;
SET LOCK_TIMEOUT -1;
"""


@contextmanager
def request(catalog, authority, token, action, query, fulltext, clock):
    if (catalog is authority or action not in ("search", "open", "knowledge")
            or bool(catalog._connect) != bool(authority._connect)
            or (catalog._runtime, authority._runtime) not in ((None, None), ("catalog", "authority"))
            or not isinstance(token, str) or not token):
        raise PermissionError()
    if action == "search" and (not isinstance(query, str) or not query.strip() or len(query) > 1024):
        raise ValueError("Invalid search text")
    if action != "search" and (query is not None or fulltext):
        raise ValueError("Unexpected search parameters")
    adapter = SqlRequest if catalog._connect else MemoryRequest
    current = adapter(action, query, fulltext)
    marker = _current.set(current)
    try:
        if not catalog._connect:
            current.bind(catalog, authority, token, clock)
            yield current
            return
        connection = catalog._connect()
        try:
            connection.autocommit(True)
            with connection.cursor() as cursor:
                catalog._verify_connection(cursor)
                try:
                    cursor.execute(_CLEAN)
                    try:
                        current.bind(cursor, catalog, authority, token, clock)
                    except Exception as error:
                        if error.args and error.args[0] == 51001:
                            raise PermissionError() from None
                        raise
                    yield current
                finally:
                    cursor.execute(_CLEAN + "USE " + _database(catalog._database) + ";")
        finally:
            connection.close()
    finally:
        current.close()
        _current.reset(marker)
