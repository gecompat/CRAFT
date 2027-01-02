"""Request-local SQL retrieval and a deterministic in-memory test adapter."""

from contextlib import contextmanager
from contextvars import ContextVar
from enum import IntEnum
from hashlib import sha256
from itertools import product
import json
import math
import re
import time
from typing import NamedTuple
from uuid import uuid4

from .authority import resolve_session
from .sql_search import _database, _normalized, admit, needle, phrase_key, words
from .store import _decode, _encode

_LIMIT = 100
_current = ContextVar("search_request", default=None)

PROFILES = {"A": "e5-small-fd1525a9:prefix-v1:mean:384:cos:v1",
            "B": "e5-small-fd1525a9:prefix-v1:mean:384:cos:reverse-v1"}
# B reverses the coordinates of the same E5 embeddings, preserving cosine.
_MIN_SEMANTIC_COSINE = 0.81
_CALIBRATED_COSINE = {PROFILES["A"]: _MIN_SEMANTIC_COSINE, PROFILES["B"]: _MIN_SEMANTIC_COSINE}
_DEFINITION = re.compile(
    r"(?:was (?:ist|sind|bedeutet|bedeuten|versteht man unter)|what (?:is|are)) (?P<term>.+)"
    r"|what does (?P<meaning>.+) mean"
)
_TERM_WORD = re.compile(r"[^\W\d_][^\W_]*(?:-[^\W_]+)*")
_ARTICLES = {"a", "an", "the", "der", "die", "das", "ein", "eine", "einen"}
_COORDINATORS = {"and", "or", "und", "oder", "vs", "versus"}
_SPELLINGS = {"modeling": ("modeling", "modelling"), "modelling": ("modeling", "modelling")}


class TopicPriority(IntEnum):
    WORDS = 1
    PHRASE = 2


class SearchSource(NamedTuple):
    """Source and authority revision captured by a trusted search caller."""

    document: str
    revision: str
    issuer: str
    authority_revision: int


class DefinitionTopic(NamedTuple):
    phrases: tuple[str, ...]
    word_groups: tuple[tuple[str, ...], ...]


def definition_topic(query: str) -> DefinitionTopic | None:
    """Return whole-phrase and whole-word keys for an explicit definition."""
    if len(query) > 160:
        return None
    match = _DEFINITION.fullmatch(_normalized(query).removesuffix("?").rstrip())
    if not match:
        return None
    term = match["term"] or match["meaning"]
    first, separator, rest = term.partition(" ")
    if separator and first in _ARTICLES:
        term = rest
    quotes = {'"': '"', "'": "'", "“": "”", "„": "“"}
    if len(term) > 1 and quotes.get(term[0]) == term[-1]:
        term = term[1:-1]
    tokens = term.split()
    if (not 2 <= len(tokens) <= 5 or _COORDINATORS.intersection(tokens)
            or not all(_TERM_WORD.fullmatch(token) for token in tokens)):
        return None
    spellings = tuple(_SPELLINGS.get(token, (token,)) for token in tokens)
    phrases = tuple(needle(" ".join(variant)) for variant in product(*spellings))
    groups = tuple(dict.fromkeys(spellings))
    # Repeating the same word or alternating spellings does not make a
    # single word sufficient for the second priority group.
    word_groups = (tuple(tuple(needle(word) for word in group) for group in groups)
                   if len(groups) > 1 else ())
    return DefinitionTopic(phrases, word_groups)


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

    def __init__(self, action, query, fulltext, *, touch_activity):
        self.request_id = uuid4().hex
        self._active = True
        self._action = action
        self._query = query
        self._fulltext = fulltext
        self._touch_activity = touch_activity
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

    def require_search_source(self, source: SearchSource):
        self._check("search")
        if (type(source) is not SearchSource
                or type(source.authority_revision) is not int
                or type(source.document) is not str or type(source.revision) is not str
                or (source.issuer, source.authority_revision) != (self.issuer, self.revision)
                or not self._has_search_source(source.document, source.revision)):
            raise PermissionError("Request unavailable")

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
            if self._touch_activity and now - session["last"] > 1:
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

    def _has_search_source(self, document, revision):
        return any(label == document and item["revision"] == revision
                   for label, item, _ in self.pages.values())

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
        relevant = sorted((entry for entry in scores if entry[0] >= minimum), reverse=True)[:_LIMIT]
        return self._remember([anchor for _, anchor in relevant])

    def semantic_topic(self, profile, question, topic):
        ranking = self.semantic(profile, question)
        matched = {}
        for anchor in ranking:
            key = phrase_key(self.pages[anchor][2]["blocks"])
            if any(phrase in key for phrase in topic.phrases):
                matched[anchor] = TopicPriority.PHRASE
            elif topic.word_groups and all(any(word in key for word in group)
                                           for group in topic.word_groups):
                matched[anchor] = TopicPriority.WORDS
        return ranking, matched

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


_SEMANTIC_FROM = """FROM #Pages
    CROSS APPLY (VALUES (VECTOR_DISTANCE('cosine',embedding,@query))) d(distance)
    WHERE profile=%s AND space=%s AND d.distance<=%s
    ORDER BY d.distance,anchor DESC
"""
SEMANTIC = f"""
    DECLARE @query vector(384)=CAST(%s AS vector(384));
    SELECT TOP (100) anchor {_SEMANTIC_FROM};
"""
_SEMANTIC_TOPIC = f"""
    DECLARE @query vector(384)=CAST(%s AS vector(384));
    WITH ranked AS (
        SELECT TOP (100) anchor,d.distance,phrase {_SEMANTIC_FROM}
    ), word_groups AS (
        SELECT value FROM OPENJSON(%s)
    )
    SELECT anchor,CASE WHEN EXISTS (
        SELECT 1 FROM OPENJSON(%s) t
        WHERE CHARINDEX(t.value,ranked.phrase COLLATE Latin1_General_100_BIN2)>0
    ) THEN {TopicPriority.PHRASE.value}
    WHEN EXISTS (SELECT 1 FROM word_groups) AND NOT EXISTS (
        SELECT 1 FROM word_groups g WHERE NOT EXISTS (
            SELECT 1 FROM OPENJSON(g.value) w
            WHERE CHARINDEX(w.value,ranked.phrase COLLATE Latin1_General_100_BIN2)>0
        )
    ) THEN {TopicPriority.WORDS.value} ELSE 0 END
    FROM ranked ORDER BY distance,anchor DESC;
"""


class SqlRequest(Request):
    def bind(self, cursor, catalog, authority, token, clock):
        self.cursor = cursor
        self.actor, self.issuer, self.revision, self.cutoff = admit(
            cursor, catalog, authority, token, clock, self._query, self._fulltext, self._action,
            touch_activity=self._touch_activity)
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

    def _has_search_source(self, document, revision):
        return bool(self._rows("""
            DECLARE @document nvarchar(max)=%s, @revision nvarchar(max)=%s;
            SELECT TOP (1) 1 FROM #Pages
            WHERE document COLLATE Latin1_General_100_BIN2=@document
              AND DATALENGTH(document)=DATALENGTH(@document)
              AND revision COLLATE Latin1_General_100_BIN2=@revision
              AND DATALENGTH(revision)=DATALENGTH(@revision);
        """, (document, revision)))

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

    def _semantic_params(self, profile, question):
        vector, minimum = self._semantic_query(profile, question)
        return json.dumps(vector, allow_nan=False), profile, question["profile"], 1 - minimum

    def semantic(self, profile, question):
        params = self._semantic_params(profile, question)
        return self._remember([row[0] for row in self._rows(SEMANTIC, params)])

    def semantic_topic(self, profile, question, topic):
        params = self._semantic_params(profile, question)
        rows = self._rows(_SEMANTIC_TOPIC, (*params, json.dumps(topic.word_groups), json.dumps(topic.phrases)))
        return self._remember([anchor for anchor, _ in rows]), {
            anchor: TopicPriority(priority) for anchor, priority in rows if priority
        }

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
def request(catalog, authority, token, action, query, fulltext, clock, *, touch_activity=True):
    if type(touch_activity) is not bool:
        raise TypeError("touch_activity must be a boolean")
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
    current = adapter(action, query, fulltext, touch_activity=touch_activity)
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
