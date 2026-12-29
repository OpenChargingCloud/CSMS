# AGENTS.md - CSMS

For coding agents working in this repository. What the CSMS does, and why it
does it that way, is in [README.md](README.md). This file says only what an
agent gets wrong without being told.

## It is not built alone

This repository is a library and its tests. It is a submodule of
[CSMSCLI](https://github.com/OpenChargingCloud/CSMSCLI), as `libs/CSMS`, and
its projects refer to their neighbours there, `../../WWCP_Node`,
`../../WWCP_OCPP` and so on. A clone on its own does not build, and it has no
CI of its own: CSMSCLI builds and tests it, at the commit pinned there.

So a change here is done when CSMSCLI is green with it. How to get the whole,
and what the build needs, is in CSMSCLI's README and AGENTS.md.

## What is where

| Path | What it is |
|---|---|
| `CSMS/CSMS.cs`, `CSMS/CSMS.*.cs` | the CSMS, one partial class, a file per subject |
| `CSMS/CSMSAccess.cs` | its resources and its role beside the node's |
| `CSMS/HTTPAPI/` | the JSON API below `/api/v1`, a file per subject, and the payment pages |
| `CSMS/OCPI/` | a class per version of OCPI, `OCPIVersion` is what they share |
| `CSMS/OCPP/` | key pins, certificates and root certificates of the stations |
| `CSMS/WebPayments/`, `CSMS/ChargingTickets/`, `CSMS/RoamingCharges/` | the three ways a charge is paid for |
| `CSMS/Configuration/` | the CSMS's sections of the configuration file |
| `CSMS/CommandLine/` | what can be typed at its prompt |
| `CSMS/Frontend/` | the web interface, embedded into the assembly by the build |
| `CSMSTests/` | the tests |

- `CSMS/PKISetup.cs` is kept for what it knows and is not compiled.
- The log, accounts and roles, the certificate store, the clock, name
  resolution and most of the web interface are not here but in WWCP_Node, and
  the OCPP server for stations is in WWCP_OCPP's `WWCP_OCPP_Node`. Other
  programs are built on both. What all of them need is changed there.

## Build and test

From the root of CSMSCLI:

```
dotnet build libs/CSMS/CSMSTests/CSMSTests.csproj -c Release
dotnet test  libs/CSMS/CSMSTests/CSMSTests.csproj -c Release --no-build
dotnet test  libs/CSMS/CSMSTests/CSMSTests.csproj -c Release --no-build --filter "FullyQualifiedName~CardChargeTests"
```

In `libs/CSMS/CSMS/Frontend`, which no .NET test runs:

```
npm run typecheck
npm run typecheck:test
npm test
```

A change of what goes to a station or a local controller also needs CSMSCLI's
`InteropTests`.

Writing a test:

- Take a CSMS from `TestCSMSs.New`, in a `TestCSMSs.TemporaryDirectory`, with
  `TestCSMSs.Offline` as its configuration, and take it away again. No test
  reaches the network.
- A partner on this machine is only called with
  `TestCSMSs.LoopbackPartners`.
- Ports come from `TestPorts` and `ClosedPort` of WWCP_Node_TestKit.
- Wait until the thing has happened, with a generous limit, and not for a
  fixed time. A fixed wait is only for showing that nothing happens.

## Rules

Money and measurements:

- **Energy is never interpolated.** A price that changes needs a signed meter
  reading at that moment. Without one it is a billing error in the log, and
  not an estimate.
- **By itself, a running charge only becomes cheaper**, as `CheaperTariff`
  decides it. Anything else is done by hand or waits for the next charge.
- What a meter signed is kept as it came.

Stations and partners:

- **A station is not kept waiting for a partner.** Telling an EMSP is done in
  the background and tried again; a restart does not lose it.
- **OCPP 2.1 and 1.6 both.** What is done for one is done for the other, or it
  is said why not: `CSMS.Authorization.cs` and `CSMS.Authorization16.cs`,
  `CSMS.EVSEs.cs` and `CSMS.EVSEs16.cs`.
- **The idTag of a ticket in OCPP 1.6, `<EMSP>*<32 hex characters>`, is longer
  than a CiString20 on purpose.** See `TicketIds`.
- **`Accepted` only for what was done.** Nothing is answered with success that
  did not happen.

Access and secrets:

- **Every route asks for one permission** with `TryAuthorize`, before it reads
  anything. A new one also goes into the list in `CSMSAccessTests`.
- **No passwords, tokens, API keys or private keys** in the log, in an answer
  or in a message of an exception. Ticket ids go through `TicketIds.Masked`,
  and the UID of a card is shortened too.
- The web interface has no inline styles, scripts or handlers: the
  Content-Security-Policy lets none through.

Files the CSMS writes:

- Written to a temporary file with `OwnerOnlyFile.Write` and then moved, so
  that there is never half a file and nobody else can read it.
- One that cannot be read is put aside as `*.unreadable` and said in the log.
  It is not overwritten.
- They lie beside the configuration file. A new file or directory goes into
  CSMSCLI's `.gitignore`.

## Style

- Follow the file you are in: `#region` blocks, aligned declarations, `String`
  and `Boolean` rather than `string` and `bool`, PascalCase parameters, XML
  documentation, the licence header on a new file.
- Comments and texts say why, in English and in plain words. No article in
  front of a name that is put in: `SourceRulesTests` looks for it.
- Keep line endings and the byte order mark of a file as they are.
- What somebody running a CSMS can notice goes into README.md in the same
  change.

## Git

- Ask before committing or pushing, and stage files by name.
- Push here first, then move the pin in CSMSCLI: a pin nobody can fetch breaks
  every clone.
- Subject at most 62 characters, body lines at most 72, and which tests ran.
- This repository is public: no internal host names, credentials or customer
  data, in commit messages either.
