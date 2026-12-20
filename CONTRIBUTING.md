# Contributing to CRAFT

Start with the [workshop example](README.md#start-with-one-question). For a search problem, tell us the sample query, the expected page and the result you saw. For an access problem, use the [private reporting guidance](SECURITY.md) instead of a public example.

Follow the [pilot setup](docs/PILOT.md#install-the-two-packages) for code changes. When a change affects permissions or recovery, include a case that must be refused and verify that no partial result becomes visible. Use disposable resources and remove them after testing.

## Propose a change

1. Check [existing issues](https://github.com/gecompat/CRAFT/issues) for related work. Use a public issue for ordinary questions or proposals. Follow [SECURITY.md](SECURITY.md) for anything sensitive.
2. Read the [technical and documentation rules](AGENTS.md). Use a focused branch, write in English and use fictional data. Keep credentials, private paths, raw logs and real documents out of the entire submission, including commit metadata.
3. Review the diff, follow the changed links and try any runnable examples. Open a pull request describing the user-visible effect, checks performed and remaining limitations.

Only submit material you have the right to contribute under the [Apache License 2.0](LICENSE). Identify third-party sources and their terms before proposing their inclusion.
