# Synthetic Archive completion provider

`craft_app.archive_portal.ArchiveCompletionPilot` is an optional server-side
provider for a separately prepared two-output synthetic fixture. It uses
the installed CRAFT and Archive registration and completion APIs. CRAFT
does not enable the provider in its base HTTP or MCP startup.

Trusted offline setup must protect the area and bind both confirmed
transfers, the exact source revision and complete partition, a new Archive
catalog explicitly enabled for completion, and an initialized
`OperationStore`. Keep any existing schema 1 catalog separate. Use a
dedicated, single-writer process and a stable synthetic issuer, actor and
operation ID. Rebuild live approvals and tokens for each process. Keep a
lease on the approval set throughout the request and verify any expiry or
withdrawal through the supplied live check. The host also owns its normal
login, admin confirmation and final response authorization. Browser inputs
must never select the paths, operation, documents, receipts or identities.

The provider validates the provisioned area and approval set before
registering the two approved outputs. If the operation is incomplete it
can resume the same registrations. Once there is a receipt, repeats only
confirm the existing completion. A lost or changed binding is refused.
The response contains only an acknowledgement. Trusted code holding the
provider can resolve bounded diagnostic references. Keep diagnostics and
receipt details out of the web response.

The provider preserves the source, stored outputs and transfer journals.
To roll back exposure, withdraw the profile and retain its catalog,
operation store and original files. No live migration or source cleanup
is part of this provider.
