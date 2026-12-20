# Look up a shared lesson

The optional [CRAFT Knowledgebase](https://github.com/gecompat/CRAFT_Knowledgebase) adds statements and lookup skills to the [local PDF pilot](PILOT.md). A workshop might share “Check the valve model before applying frost instructions” while keeping its maintenance record private. Use synthetic data only.

## Check the adapter

After [installing the base packages](PILOT.md#install-the-two-packages), run this command from the application checkout.

```sh
python -B -m unittest discover -s tests -p test_knowledge.py -v
```

These tests use a simulated knowledge module and real application sessions. They check both transports, identity, revocation during a request and changes to a source. The base PDF tools work without installing the optional module.

## Connect a prepared pilot

Install the reviewed local Knowledgebase checkout in the same disposable Python environment. In this example the three project directories are siblings.

```sh
python -m pip install ../CRAFT_Knowledgebase
python -m pip check
```

Use the [application settings](PILOT.md#run-the-exercise) for an **existing synthetic catalog**, its matching live authority and its model. Supply the original files directory as `CRAFT_SOURCE` and a current operator-issued session as `CRAFT_TOKEN`. Do not reuse the short-lived data removed by the guided check. Prepare the optional store through the Knowledgebase operator API. The source of a case must match its catalog label and the revision returned by `Catalog.ingest`. Give the reader an explicit knowledge grant in the target context and review the exact statement before approving it.

Before taking a checkpoint, bind the knowledge store once to the **independently verified** issuer ID of the intended CRAFT authority. Use `from craft_app.knowledge import bind_authority` and call `bind_authority(knowledge_store, expected_issuer)` in trusted setup. Verify the ID against the original authority record. Do not select it automatically from whichever connection happens to be configured at startup. A missing or mismatched issuer blocks knowledge access, even if the new authority has the same user names. Preserve this binding during recovery.

Supply these additional settings through the trusted launcher. They never come from the browser or a tool call.

| Setting | Meaning |
| --- | --- |
| `CRAFT_KNOWLEDGE_DB` | Existing knowledge database |
| `CRAFT_KNOWLEDGE_WITNESS` | Separate current witness held outside the restored data tree |
| `CRAFT_DOMAIN` | One explicit knowledge domain |
| `CRAFT_CUSTOMER` | One explicit customer scope |

Start one transport with `python -B -m craft_app portal --knowledge` or `python -B -m craft_app mcp --knowledge`. Without the flag, neither transport loads the module. A missing module, invalid context or unconfirmed database prevents an explicitly requested knowledge session from starting.

An application that already holds an initialized catalog and a knowledge store can bind them directly. The caller owns the session and the lifetime of the loopback server.

```python
from craft_app import portal
from craft_app.knowledge import KnowledgeService

service = KnowledgeService(catalog, knowledge_store, "maintenance", "south")
with portal.serve(service, token) as server:
    print("Portal on http://127.0.0.1:%d" % server.server_port)
    server.serve_forever()
```

## Use the portal or MCP

In the portal, enter the session token, choose **Knowledge**, search for `valve` and open a result. Choose **Skills** to list accessible lookups. Select one to run it. **Inspect definition** checks a separate permission. A confidential definition remains unavailable even when execution is allowed. **Clear** removes the displayed results and the token.

Both interfaces use the same operations. The HTTP path is a slash followed by the tool name. Each request accepts only the listed fields.

| MCP tool | JSON input | Output |
| --- | --- | --- |
| `knowledge_search` | `{"query":"valve"}` | `hits` containing statement keys and text |
| `knowledge_open` | `{"key":"…"}` | Statement key and current text |
| `knowledge_skills` | `{}` | `skills` containing skill keys and names |
| `knowledge_run` | `{"key":"…"}` | Skill key and current answer |
| `knowledge_skill` | `{"key":"…"}` | Skill key, name and target statement reference |

Use the key from a permitted search or skill list. A key grants no access. The service derives the actor from the live session, checks scope and source revision and rejects changes detected before output. A separately approved statement can survive loss of access to the underlying case. A changed, missing or retired original blocks the statement. A withdrawn release cannot be retrieved by reusing an old key.

All five operations require a module with the explicit `on_expiry` callback. If the module lacks it, knowledge requests fail closed. Search and skill lists omit entries already expired at selection. The earliest finite deadline among the selected entries' sources and releases applies to the whole response. If that deadline arrives before handoff, the portal sends a generic 403 and MCP reports an unavailable result.

The portal buffers the status, headers and body together. Standard output uses a complete JSON-RPC line. CRAFT checks the catalog, source files, rights, live session, knowledge generation and deadline again after preparing the response. These checks span independent stores and cannot provide an atomic snapshot or recall bytes already handed to the transport.

The client has no tools for granting permissions, publishing, recording interactions or calling external services. Skills return live statements and cannot execute arbitrary code. Reload after changes. Revocation blocks subsequent authorized reads but cannot recall text already delivered. Close the session and dispose of its isolated test resources when finished.
