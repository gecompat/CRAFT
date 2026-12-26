# Read a consistent set of authorized revisions

The portal and local tools use the same search and page lookup boundary.
Each independent read checks the current identity and permissions once.
A login identifies a reader. Later grants and restrictions take effect on
the next request, including another page lookup with the same login.

## Prepare SQL Server

Use SQL Server 2025 with compatibility level 170 and separate dedicated
catalog and authority databases on one instance.

### Provision outside the serving process

Start with empty databases and use `Store(connect)` in the operator's
setup code. It creates and seeds the permanent tables and indexes. For
hybrid lookup install Full-Text Search and run
`craft_app.sql_search.ensure_fulltext(cursor)` on a catalog connection in
autocommit mode under the setup identity. Wait for successful population.
Provisioning and login or user grants belong to the operator.

Keep the setup identity separate from the serving identity. For dedicated
databases that already exist, setup uses `CREATE TABLE` on each database,
`ALTER` on its `dbo` schema, and the reads and seed inserts used by
`Store(connect)`. The hybrid setup also uses `CREATE FULLTEXT CATALOG`
on the catalog database, `REFERENCES` on the full-text catalog and
`ALTER` on `dbo.craft_passages`. [Full-text index permissions](https://learn.microsoft.com/en-us/sql/t-sql/statements/create-fulltext-index-transact-sql#permissions).

Use a separate operator identity for publishing and replacing catalog data.
In addition to reads on the three catalog tables, publishing uses `UPDATE`
on `craft_metadata(generation,payload)` and
`craft_search_state(generation)`, and `INSERT` and `DELETE` on
`craft_passages`. Keeping authority policy and issuing sessions are
operator actions. The pilot stores those changes in the same authority
metadata row used for session updates.

### Open the verified databases at runtime

The portal and MCP session use `Store.open(connect, database=..., store_id=...,
role=...)` with the catalog or authority role. Record each expected ID
under independent operator control after verifying the installation.
In each verified database the operator can obtain the name and ID with
this query.

```sql
SELECT DB_NAME(), CONVERT(varchar(36),store_id)
FROM dbo.craft_search_state WHERE singleton=1;
```

Supply the names as `CRAFT_DB` and `CRAFT_AUTH_DB` and their respective
IDs as `CRAFT_DB_ID` and `CRAFT_AUTH_DB_ID` through the trusted launcher.
Use the exact database names. If upgrading an existing deployment,
verify and record both IDs before restarting with the new application.
Keep the previous launch settings available for rollback. Missing or
wrong settings, a missing singleton, an incompatible structure or a
stale catalog projection stop startup. The serving process performs
no schema setup or migration. A legacy catalog needs a verified rebuild
or the [controlled restore procedure](RECOVERY.md) into a fresh catalog.

Map the same serving login to both databases so the catalog connection
can also read the authority and touch its current session. Grant the
serving user the following permissions within those databases.

| Database | Required permissions for portal and MCP |
| --- | --- |
| Catalog | `CONNECT` and `SELECT` on `dbo.craft_metadata`, `dbo.craft_search_state` and `dbo.craft_passages` |
| Authority | `CONNECT`, `SELECT` on `dbo.craft_metadata` and `dbo.craft_search_state`, and `UPDATE` on the `generation` and `payload` columns of `dbo.craft_metadata` |

Use normal `public` access to local temporary tables, object metadata
for the granted tables, and SQL Server application locks. The serving
login needs no persistent DDL, role administration, catalog writes,
authority projection access or full-text setup privileges. Authority
updates are still privileged because the session data and policy share
one payload. Keep the connection factory and serving credentials private.
Hybrid lookup refuses missing, incompatible or incomplete full-text
indexes and never substitutes another search mode.

## How a read works

- The application verifies the authority connection with a fresh session
  lock visible from the catalog connection in the expected authority database.
  Each database also has its own persistent identifier. The SQL transaction
  locks the authority row first and then the catalog generation. It samples
  server UTC after both locks. Login issuance uses the same server clock.
- Direct and group grants form the positive set. A denial or retirement
  overrides every grant. Validity includes the start and excludes the end.
  Repeated assignments count once. Missing membership definitions, malformed
  intervals and ambiguous account keys fail closed. The last-use update
  belongs to the same short transaction.
- Catalog publication updates the page projection and metadata atomically.
  An altered projection row receives a new technical key. One local SQL table
  holds the permitted document keys. A second contains their exact current
  page revisions, evidence and embeddings for this read. No catalog payload
  or unbounded list of page contents is sent to the client process.
- Exact search uses Unicode normalization, case folding and explicit word
  and block boundaries. Hybrid search also calls `CONTAINSTABLE` with a
  literal word sequence and a neutral word breaker. A separate indexed
  marker checks visibility of each permitted projection key. The membership
  test uses no global hit limit and discards the global full-text rank. Both
  literal branches order matches by anchor. Publication converts the JSON
  embedding once into a native `vector(384)` column, preserved in the local
  page table. Semantic search ranks permitted pages within their compatible
  384-dimensional profile. Native `VECTOR_DISTANCE` filters by relevance
  before ranking. Each branch returns up to 100 anchors. Details can be
  requested only for anchors selected in this read.
- The transaction commits before embedding a question or waiting on a
  model. The same dedicated connection remains leased while its temporary
  tables are needed. A request marker prevents reuse in another context.
  Completion, cancellation and failure release the tables and the connection.
  A lost connection requires a new request. The service never widens the
  existing one or reconstructs it from a previous answer.
- The trusted knowledge adapter can check an origin file reference for an
  independently reviewed release. This internal check still requires the
  exact current revision, availability and a non-retired origin. It confers
  no page access. Never expose the internal reference or its existence to
  callers. A separate direct read requires its own permission.

This implementation uses the pilot's document grants and page boundaries.
It does not authorize partial disclosure of a shared original. Physical
source validation and permitted processing routes remain separate controls.

## Semantic relevance

Profiles A and B use the same [pinned E5 model](PILOT.md#reproduce-the-pilot),
prefixes and pooling. B reverses the coordinates, preserving cosine
similarity. Both require a similarity of at least 0.81 before a passage
enters semantic ranking. Unknown embedding spaces are rejected. The same
rule applies to the semantic branch of hybrid search. Its literal branches
still contribute independently. A completed search can return zero hits.

For short English and German definition questions about a multiword term,
semantic mode can prioritize pages that contain the contiguous term in their
evidence. At least two accessible matches must already qualify for semantic
retrieval. Matching honors page, word and block boundaries and recognizes
`modeling` and `modelling` as spelling variants. With that corroboration,
pages containing every distinct word of the term also receive priority,
after the contiguous phrase matches. The words must appear on the same
page. All semantic hits remain available, with their usual relative order
within each group. Without corroborating pages, the order follows the
regular semantic ranking.

At this threshold the synthetic calibration retained 10 of 12 paraphrases
and admitted 8 of 288 mismatched pairs. The independent German and English
check retained 6 of 8 paraphrases, rejected every pair from the 12 unrelated
queries, and admitted 3 of 56 crossed pairs. The scores overlap. Relevance
can still be missed or overstated. These small sets justify the pilot's
threshold for this specific model and input preparation. Assess relevance
again if either changes.

## Repeat the checks

With the [pilot packages](PILOT.md#install-the-two-packages) installed, run
`python -B -m unittest discover -s tests -p test_search_request.py`.
With the already verified local artifacts, reproduce the relevance check
with `python -B tests/search_relevance_calibration.py <model-directory>`.
The memory adapter is an explicit test backend. Its literal token matching
is deterministic and does not emulate SQL Server language processing.
Mixing a memory catalog and a SQL authority is rejected.

For the additional native check, supply two fresh connection factories to
`exercise_sql(connect_catalog, connect_authority)` in
[the request tests](../tests/test_search_request.py). Each factory must open
a fresh pymssql connection to its own disposable, empty database. The test
writes synthetic content and policies. Discard both databases and any
temporary login in the calling harness even on failure. Never run this
against a shared database. The check covers a grant after login, overlapping
memberships, denial, hidden high-scoring pages, profile isolation, validity
boundaries, revision replacement, session expiry, a mismatched authority,
phrase priority for definitions across profiles, and reuse of the same SQL
connection after cancellation. Record results separately for Windows and Linux.
