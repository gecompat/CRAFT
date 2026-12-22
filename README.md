# CRAFT

Find a passage in a PDF and check it against the original page. CRAFT is for people who need to know **which document supports a statement** and whether they have permission to read it.

The current version is a local demonstration for developers and evaluators. It searches two generated German workshop documents, including a scanned page. You can compare exact and meaning-based searches through a browser interface and a client using the Model Context Protocol (MCP). Use only the supplied synthetic examples. There is no ready-to-use installation for personal files yet.

## Start with one question

**What happens to the inlet valve in freezing weather?** The two workshops give different answers.

| Look up | Where to check | What the page says |
| --- | --- | --- |
| `NORD-417` | North workshop, page 2 | The valve closes automatically. |
| `SUED-417` | South workshop, page 1 | The valve stays open. |

Open the [sample document generator](src/craft_app/fixtures.py) and look for the two codes. The northern answer is drawn into an image. The southern answer is stored as text. The [example searches](src/craft_app/clients_check.py) show how the pilot checks both pages and withholds the northern result from a reader who can only access the southern document.

## Try it locally

With Python 3.10 or later, run this from the root of a checkout to check the browser and MCP interfaces with simulated search results. The check uses a temporary loopback server and requires no database or model.

```sh
cd src
python -B -m unittest discover -s ../tests -p test_interfaces.py -v
cd ..
```

A successful run ends with `OK`. To search the generated PDFs with a real model, follow [Run the PDF pilot](docs/PILOT.md). For library code, see [CRAFT Shared](https://github.com/gecompat/CRAFT_Shared).

Each PDF search keeps the permissions and document versions it started with. Opening a page checks access again, even within the same session.

With the optional [knowledge module](docs/KNOWLEDGE.md), a second workshop can look up an approved lesson without seeing the original case.

[How search and recovery work](docs/RECOVERY.md) · [Public plan](docs/PLAN.md) · [Contribute](CONTRIBUTING.md) · [Report a security concern](SECURITY.md) · [Apache 2.0 license](LICENSE)
