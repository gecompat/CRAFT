# Run the PDF pilot

This guided check generates the [two workshop documents](../README.md#start-with-one-question), indexes them and compares the results for two readers. The runner starts and closes its own clients. It does not leave a portal running. Work only in a disposable environment.

## Install the two packages

Use Python 3.10+ in an empty virtual environment. The commands assume the [shared library](https://github.com/gecompat/CRAFT_Shared) and this checkout are in sibling directories named `CRAFT_Shared` and `CRAFT`. Adjust the relative path if needed. The sample PDFs use DejaVu Sans or Arial. From the project root, install both local packages in one operation. Do not fetch an unrelated package with a similar name.

```text
python -m pip install ../CRAFT_Shared .
python -m pip check
python -B -m unittest discover -s tests
```

For the optional browser check, include the browser extra by replacing the final dot on the install line with `".[browser]"` and have Microsoft Edge installed. Unit tests use synthetic data and local loopback connections. The complete exercise requires the prerequisites below.

## Reproduce the pilot

1. Use a disposable SQL Server 2025 Standard Developer instance. Create three **empty, dedicated** databases for the catalog, live permissions and recovery. Use an isolated test login limited to these databases. Setup uses CREATE TABLE, ALTER on the test schema, SELECT, INSERT, UPDATE and session/transaction application locks. Never point this exercise at an existing collection. Run the server locally or through a protected tunnel.
2. Provide Tesseract 5 and German trained data on the process path. The synthetic scan renderer uses DejaVu Sans on Ubuntu or Arial on Windows. The full exercise was tested on Linux and the supplementary browser path on Windows. Select an environment by its capabilities. The tested OS versions are examples. CPU inference needs no external model service.
3. Supply the following two files from the [pinned model revision](https://huggingface.co/intfloat/multilingual-e5-small/tree/fd1525a9fd15316a2d503bf26ab031a61d056e98) after checking applicable terms. Place both directly in one local model directory. The loader verifies SHA-256 before use.

| Source | Local file | SHA-256 |
| --- | --- | --- |
| onnx/model.onnx | model.onnx | `ca456c06b3a9505ddfd9131408916dd79290368331e7d76bb621f1cba6bc8665` |
| tokenizer.json | tokenizer.json | `0b44a9d7b51c3c62626640cda0e2c2f70fdacdc25bbbd68038369d14ebdf4c39` |

## Run the exercise

1. Supply process-local settings through a trusted launcher. Use `CRAFT_HOST`, `CRAFT_PORT`, `CRAFT_USER`, `CRAFT_PASSWORD`, `CRAFT_DB`, `CRAFT_AUTH_DB`, `CRAFT_RECOVERY` and `CRAFT_MODEL`. Keep credentials out of arguments, logs and source control. The three database names must be distinct. The runner creates temporary synthetic PDFs, short-lived sessions and separate keys for the snapshot and its recovery record. It never needs a real account or original document.
2. Run `python -B -m craft_app.pilot`. For a second, independent run, use fresh empty databases and `python -B -m craft_app.pilot --windows` for the supplementary browser run. A successful process prints a JSON summary. Review counts and errors before acceptance. The runner removes its temporary files. **The operator must dispose of the isolated SQL resources and test login after verification**, including failed attempts. Do not reset a shared database.

## Check the result and clean up

The complete run should exit successfully and print a JSON report. Check `clients` for the HTTP and MCP results, including the denied search and denied direct open. The full exercise also checks `replay` after recovery. The optional Windows run adds browser checks and stops after the permission checks. It does not run the full load and recovery exercise.

After the run, remove the disposable environment, temporary package builds and any model copies created only for this check. Retain the report only if needed and safe to share. See [search and recovery](RECOVERY.md) for the limits of the result.
