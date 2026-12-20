# Read a consistent set of authorized revisions

The portal and local tools use the same search and page lookup boundary.
Each independent read checks the current identity and permissions once.
A login identifies a reader. Later grants and restrictions take effect on
the next request, including another page lookup with the same login.

## Prepare SQL Server

Use SQL Server 2025, compatibility level 170, on one instance with separate
dedicated catalog and authority databases. Use the same trusted application
principal for both. It needs access to the metadata and the search projection,
cross-database reads, updates to session metadata, local temporary tables and
application locks. Setup creates tables and indexes. Hybrid lookup additionally
requires the Full-Text Search component and permission to create a full-text
catalog and index. No automatic substitution of another mode occurs if the
component is missing or population is incomplete.

For a new installation start with empty databases. A pre-existing metadata
database does not have a confirmed search projection. Opening a store creates
the additional schema but leaves an older nonempty catalog unavailable for
search until a verified rebuild publishes a matching generation. Use a fresh
catalog and the [controlled restore procedure](RECOVERY.md), or repeat the
approved ingestion into an empty catalog. Check the original revisions,
authority, counts, denied cases and all search modes before switching.
Preserve the previous installation until the replacement passes those checks.
Do not reset generation markers or reuse old full-text keys manually.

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
  page table. Native `VECTOR_DISTANCE` orders
  only the permitted pages in a compatible 384-dimensional profile by cosine
  distance. Each branch returns up to 100 anchors. Details can be requested
  only for anchors selected in this read.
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

## Repeat the checks

With the [pilot packages](PILOT.md#install-the-two-packages) installed, run
`python -B -m unittest discover -s tests -p test_search_request.py`.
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
and reuse of the same SQL connection after cancellation. Record results
separately for Windows and Linux.
