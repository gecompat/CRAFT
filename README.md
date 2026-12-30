# CRAFT Universe

CRAFT Universe is designed to help people and teams find answers in their own document collections, check the passages behind those answers, and share reviewed lessons with a defined audience. A connected AI application can use the Model Context Protocol (MCP) to search and open evidence within the reader's access rights. The public pilots demonstrate these workflows with fictional records and sample files.

[Projects and examples](#projects-and-examples) · [PDF example](#start-with-one-question) · [Quick check](#try-it-locally) · [Sources and access](#sources-and-access) · [Operating options](#operating-options)

## Projects and examples

| Project | Role and current public state |
| --- | --- |
| **CRAFT** | The base application owns search, source references, access checks, the browser portal and the `craft-universe` MCP server. The local PDF pilot runs with CRAFT Shared. Knowledgebase is optional, and the base application works independently of Archive and Safe. |
| [**CRAFT Shared**](https://github.com/gecompat/CRAFT_Shared) | The Python library supplies PDF extraction, page-aware passage processing and controls for model selection and capacity. The application using it owns access decisions and document storage. |
| [**CRAFT Knowledgebase**](https://github.com/gecompat/CRAFT_Knowledgebase) | The optional local Python pilot turns private observations into suggestions for human review and supports separately approved lessons for a defined audience. CRAFT can expose approved lessons and lookup skills through the portal and MCP when an operator configures a prepared Knowledgebase store. |
| [**CRAFT Archive**](https://github.com/gecompat/CRAFT_Archive) | The standalone local Python pilot reviews supplied scan metadata, copies explicitly assigned originals and previews changes to existing placements. Its local catalog preserves page references through confirmed moves and returns. Connecting those updates to an installed CRAFT index or portal is the caller's responsibility. [Archive catalog exercise](https://github.com/gecompat/CRAFT_Archive/blob/main/docs/CATALOG.md#try-the-synthetic-exercise) |
| [**CRAFT Safe**](https://github.com/gecompat/CRAFT_Safe) | A planned personal vault for highly sensitive information such as passwords. Its design uses CRAFT identity services and a protected client for retrieval. The public repository contains the design outline and plan. |

In the PDF pilot, Shared extracts text and prepares passages for CRAFT. CRAFT checks access, ranks permitted passages and returns links to evidence through the browser portal or the [`craft-universe` MCP server](docs/PILOT.md#connect-an-mcp-client). With the optional Knowledgebase connected, those interfaces also serve approved lessons. Archive runs its own local filing exercises today. Safe's protected retrieval flow is planned.

**Share a lesson.** A reviewer approves “Check the valve model before applying frost instructions” for a second workshop. A reader there can retrieve the approved statement without access to the private repair note. Once the release is withdrawn, a new lookup omits it. The review includes checking the text for identifying details. [Knowledgebase workshop example](https://github.com/gecompat/CRAFT_Knowledgebase#try-it-locally) · [Connect the optional module](docs/KNOWLEDGE.md)

**File an incoming document.** A scan contains two fictional letters. An operator reviews which pages belong to each letter. Permission for one letter is insufficient to copy the shared original. Once the full file is explicitly approved for copying, the pilot can copy it, verify the destination and leave the original in place. [Archive copy exercise](https://github.com/gecompat/CRAFT_Archive/blob/main/docs/PILOT.md)

**Review a change to the filing rule.** An operator previews a change from year folders to year and supplier folders, then confirms a selected move. The reclassification pilot works on one local volume under exclusive control of the managed paths and keeps the file's revision and page order. [Archive reclassification exercise](https://github.com/gecompat/CRAFT_Archive/blob/main/docs/RECLASSIFY.md)

**Retrieve a sensitive item.** In Safe's planned workflow, a person authorizes retrieval of a fictitious password in a protected CRAFT client. The design keeps the vault contents out of language models and MCP responses. [Safe retrieval example and plan](https://github.com/gecompat/CRAFT_Safe/blob/main/docs/PLAN.md#planned-retrieval-example)

## Start with one question

**What happens to the inlet valve in freezing weather?** The two fictional workshops give different answers.

| Search for | Source page | What the page says |
| --- | --- | --- |
| `NORD-417` | North workshop, page 2 | The valve closes automatically. |
| `SUED-417` | South workshop, page 1 | The valve stays open. |

The [sample generator](src/craft_app/fixtures.py) draws the northern answer into an image and stores the southern answer as text. The PDF pilot compares exact and meaning-based searches and opens each cited page. A reader with access only to the southern document gets no northern hit and cannot open its page in either interface. See the [example searches and access checks](src/craft_app/clients_check.py).

For a Python application that needs an exact result first and an optional candidate to review later, see the [local progressive search pilot](docs/PROGRESSIVE_SEARCH.md). The portal and MCP retain their existing exact, semantic and hybrid search modes.

## Try it locally

Use Python 3.10 or later on Windows or Linux. Place the [CRAFT](https://github.com/gecompat/CRAFT) and [CRAFT Shared](https://github.com/gecompat/CRAFT_Shared) checkouts side by side, with the shared checkout named `CRAFT_Shared`. Run this from the root of the CRAFT checkout. Use `python3` if that is the Python command on your system.

```sh
python -B -c "import sys, unittest; sys.path[:0] = ['src', 'tests', '../CRAFT_Shared/src']; unittest.main(module='test_interfaces', argv=['unittest', '-v', 'PortalTests', 'ProtocolTests.test_lifecycle_and_validation'])"
```

A successful run reports nine tests and ends with `OK`. It checks the portal over loopback HTTP and MCP request handling in process using simulated results. It uses CRAFT and Shared directly from the checkouts with the Python standard library. To exercise a separate MCP client process and generate and search actual sample PDFs, follow the [PDF pilot guide](docs/PILOT.md).

## Sources and access

CRAFT keeps original PDFs separate from the catalog. A hit includes the document revision, page and an anchor for opening the evidence. Each search determines the reader's permissions and eligible revisions before ranking. Opening a citation or running another search checks current access again, even in the same session. A citation identifies the evidence and carries no permission of its own. [Search and recovery](docs/RECOVERY.md)

Private source material and a lesson approved for sharing have separate permissions. Knowledgebase requires a human release decision and a valid origin for the lesson. The lookup pilot is for synthetic records. Personal files and secrets are outside the public pilot's scope. [Knowledgebase access guide](https://github.com/gecompat/CRAFT_Knowledgebase/blob/main/docs/ACCESS.md)

**Planned sources and actions.** Mail is a candidate source for search alongside documents. The [routing and context plan](docs/PLAN.md#routing-and-context) describes how an AI application could pass approved context to another application. The pilot has no mail connector. Permission to search a message would grant no permission to send one.

## Operating options

Start with the simulated check on a workstation. The full PDF pilot uses an isolated SQL Server setup, local OCR and a locally supplied model. A configured installation can serve the portal on the same machine or use the documented HTTPS options. Operators can use the Windows and Linux installer with approved wheels for supervised operation in a qualified test setup. MCP clients use the configured local `craft-universe` process and the same access rules as the portal. [Pilot and portal setup](docs/PILOT.md) · [Installer guide](docs/INSTALL.md)

[Public plan](docs/PLAN.md) · [Contribute](CONTRIBUTING.md) · [Report a security concern](SECURITY.md) · [Apache 2.0 license](LICENSE)
