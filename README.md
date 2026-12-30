# CSMS

![The EV charging test environment, the CSMS (CSMS) highlighted](docs/EVChargingTestEnvironment.svg)

One EV Charging Station Management System, with a web interface in front of it:
a C# HTTP backend built on [Hermod](https://github.com/Vanaheimr/Hermod), and a
frontend of HTML, SCSS and TypeScript bundled by webpack and embedded into the
assembly - so the CSMS is one binary to deploy and needs nothing installed
beside it.

Below it is [WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node): what
every one of these programs is before it is anything in particular - the log,
the configuration file, name resolution and the time, a certificate store, the
accounts, and the HTTP server with the web interface behind it. The vehicle of
[EV](https://github.com/OpenChargingCloud/EV) is one of those with a battery,
[ChargingStation](https://github.com/OpenChargingCloud/ChargingStation) one
with EVSEs; this CSMS is one with a server on a port of its own for the
charging stations, the OCPI endpoints its roaming partners call, and the OCPP
node it speaks through.

Nothing is rendered on the server. The browser loads one bundle and talks to the
CSMS over a JSON API and one Server-Sent Events stream.

```
  browser  ──  GET  /                       the SPA stub and the bundle
           ──  POST /api/v1/auth/login      the session cookie
           ──  GET  /api/v1/configuration   what the CSMS is made of
           ──  GET  /api/v1/logs            what happened up to now
           ──  GET  /api/v1/events          and everything from now on (SSE)
           ──       /ext/...                the HTTPExt API: accounts, API keys
```

A CSMS sits above the charging stations and the local controllers that connect to
it, and is the thing they are all pointed at. That is what the web interface is
for: it is the one place where somebody can see which of them got in, which were
turned away and why, without reading a log file over somebody else's shoulder.

Beside that it is a charge point operator in OCPI: the e-mobility service
providers whose customers charge at those stations are peered with it, it
publishes the locations its stations stand at, and it takes what the partners
push. Two protocols and one box - separate ports, separate identities, separate
stores - and what ties them together is that an operator with no stations has
nothing to publish and an operator with no partners has nobody to publish it to.

This is built the same way as
[ChargingStation](https://github.com/OpenChargingCloud/ChargingStation) and
[LocalController](https://github.com/OpenChargingCloud/LocalController). The
DNS and NTS configuration, the clock and the event log are the node's below,
and so the very code the station runs; the charging station server, the
certificate and trust stores and the station logins are the same thing done at
the other end of the same connection.


## Who may open it: `HTTPExtAPI`

A CSMS is the back end of an estate: the people who read it are not the people
who configure it, the machines that call it are not people at all, and both
outlive any one of its operators. So the HTTP server of this CSMS carries
Hermod's `HTTPExtAPI` - accounts, groups, organizations and API keys, kept in a
directory of its own - at `/ext`, beside the JSON API at `/api` and the web
interface at `/`.

The vehicle, the charging station and the local controller sign in against the
same thing, and their roles are groups in it with names that overlap on purpose:
all four have `systemadmin` and `viewer`, three of them have `cpo`. So handing
one `HTTPExtAPI` to several of them makes one sign-in open all of them, with
each still deciding for itself what a role permits - which is what
[EVChargingTestEnvironment](https://github.com/OpenChargingCloud/EVChargingTestEnvironment)
does with `--shared`.

One HTTP server, one port, three things registered on it: the accounts and the
web interface by the node below, and the JSON API - the routes every node
answers, the node's `NodeHTTPAPI`, with the CSMS's own on top: the charging
station server and OCPI. A request goes to the most specific of them, so the
single-page-application catch-all only ever gets what neither of the other two
claims - `AnUnknownAPIPathAnswersJSONAndNotTheStub` says so.

```csharp
var csms = new CSMS(HTTPPort: IPPort.Parse(2351));

csms.HTTPServer   // the one server everything is registered within
csms.ExtAPI       // the accounts at /ext
csms.API          // the JSON API at /api: the node's, and the CSMS's routes
csms.Node         // the OCPP 2.1 CSMS node
```

The OCPP node's own HTTP APIs are switched off on purpose. Left alone an
`ACSMSNode` builds a second HTTP server and a second `HTTPExtAPI` on a port it
picks itself; one CSMS should be one address to point a browser at, so the
server and the HTTPExt API are the node's below, made where the listening
address, the port and the moment of starting are decided, and the OCPP node is
handed a role rather than a socket.


## What it can be told

| Page | What it changes | Permission |
|------|-----------------|------------|
| Configuration | nothing - it answers "what am I running" | `configuration:read` |
| DNS client | the name servers, how they are asked and what each is held to; a test lookup, of all of them or of one | `dns:edit`, `dns:run` |
| NTS client | the time servers of the group, what it and each of them is held to; a synchronisation, and a test of each server | `nts:edit`, `nts:run` |
| SSH server | whether the command line is served over SSH, on which port, and whether passwords open it - in effect at once; its host key, who is connected, the keys of the accounts and what it offers | `ssh:edit` |
| Certificate store | the roots and the server certificates this CSMS believes, and what each is for - certificates alone, no private key | `certificates:edit` |
| Identities | who this CSMS is as a client, each with its private key: its TLS identities | `certificates:edit` |
| Charging station server | the port, TLS, how a station may authenticate (OCPP's security profiles) | `stations:edit` |
| Server certificates | the keys and chains this CSMS presents | `certificates:edit` |
| Client trust | the chains a station's certificate may come from | `certificates:edit` |
| WebSocket logins | who may sign in, and with what; which login is a local controller's | `stations:edit` |
| Commissioning | whether a tool may speak OCPP to this CSMS over its SSH server, on the subsystem `ocpp@open.charging.cloud` - as an account that may run `commissioning`, the system administrator unless a role says otherwise; on or off at once, written to the `commissioning` section | `commissioning:edit` |
| Certificate signing | where the CSRs of the charging stations go - the EST server of a PKI - the certificates the stations have, and what became of the latest; a station asked for a new certificate by hand; what the stations asked of the OCSP responder | `certificates:edit` |
| Station roots | the root certificates the stations are installed - by hand, on every station connected, or on every station that starts without one - what a station has, and a certificate deleted from it | `certificates:edit` |
| OCPI | nothing - who this operator is and where its partners find it | `roaming:read` |
| Roaming partners | the EMSPs it is peered with, and the peering itself | `roaming:edit` |
| Locations | the charging locations it publishes | `locations:edit` |
| Roaming data | nothing - what travels between it and its partners | `roaming:read` |
| Logs | nothing - it reads | anybody signed in |

Looking at a page takes `read` on the resource in its column: `dns:read` for
the DNS client, `stations:read` for the charging station server. The clock, the
log and the event stream are for anybody signed in. Which roles hold what is
under "Who may open it" below.

Everything on the DNS and NTS pages takes effect the moment it is saved, for
everything inside the CSMS that resolves a name or reads a clock, and is written
to `configuration.json` in the same breath - the file first, because a change
that was applied but not written down disappears at the next start without
anybody noticing.

The node below reads the sections every one of these programs has - `dns`,
`nts` and `certificates` - and the CSMS reads its own - `ocpp`, `webSocketServer`,
`ocpi` and `certificateSigning` - from the same document; each passes over
what is the other's.
Beside the file the node keeps its certificate store, in `certificates/`, and
what it believed each server with, in `known-servers.json`. What the CSMS
presents to the charging stations and believes of them is its charging station
server's, in stores of its own beside the file: the keys it presents in
`ocpp-server-keys/`, and the chains it trusts them by in `ocpp-client-trust/`.

What this CSMS says it is in OCPP - its node id, vendor, model, serial number -
is read from the `ocpp` section of that file at the start and is deliberately
*not* changeable while running: an identification is what a charging station
knows this CSMS by, and changing it under live connections would not rename the
CSMS, it would make it a second one nobody is talking to.

The same goes for the `ocpi` section - the country code, the party
identification, the business name and the versions offered. Those are what every
roaming partner wrote into its credentials, and they have nothing to do with the
OCPP identification above. The partners themselves are *not* in that file: the
OCPI library keeps them, and what they sent, in append-only files of its own
below an `ocpi/` directory beside the configuration, one set per version, and
reads them back at every start. A partner is added or removed only once its
file has it: where that file cannot be written, the Roaming partners page is
answered 500 with why, and nothing changes. So it is with a registration:
where the file cannot take the token the partner is to call back with, nothing
is sent. Where the partner accepted and the file refused its answer, the
registration is in effect all the same - the partner uses the new tokens
already - and is written down with the next change the file takes, or when the
CSMS stops; repair the file before then, or the next start will not know it,
which the log says. Both are answered 500 with why. A partner registering here
while its file refuses is answered OCPI 3000 with HTTP 500, and the token it
came with stays valid.

An OCPI request whose handling fails is answered OCPI 3000 with HTTP 500, a
message that says nothing of this CSMS, and the request and correlation ids the
caller came with - or new ones - to quote. What failed is an error in the log,
tagged `ocpi` and `http`: what was asked, by which partner or from which
address, the ids, and what was thrown; not the headers, which carry the token.
A Basic authentication whose password is no TOTP, which is what a scanner
sends, is turned away as an unknown token, and no error.

A token no partner was given is answered 401, OCPI 2000 "Unknown access
token!", at every path of every version, before the path is asked - the
versions, the version details, the credentials and every module alike. No
token at all is not that: the versions and the version details stay open, so
that a partner finds the credentials endpoint before it registers there with
the token it was given. With `locationsAsOpenData` or `tariffsAsOpenData` in
the `ocpi` section the locations or tariffs are anybody's, and a made-up token
reads them as no token does; everything else still refuses it.

A partner is called where it says it is - the versions URL it hands in with its
credentials, and every endpoint its versions name - with its token in the
header, and so on the public internet alone: this machine, the networks beside
it and a cloud's metadata service are refused, whatever a name resolves to.
A partner on the same site, or a bench with both ends on one machine, is
allowed by `remoteNetworks` in the `ocpi` section, rules read in their order
before the rest are refused:

```json
"ocpi": { "remoteNetworks": [ "192.168.0.0/16 => ALLOW", "127.0.0.0/8 => ALLOW", "::1 => ALLOW" ] }
```

A rule may refuse as well (`"203.0.113.7 => DENY"`), and `"0.0.0.0/0 => ALLOW"`
with `"::/0 => ALLOW"` switches it off. A rule that is none stops the start
with why. The log says at every start which rules there are.

OCPI 2.3.0 is spoken to a partner over HTTPS with a token, or as messages over
the WebSocket or SSH connection to it. Which of the two is said by `transport`
in the `ocpi` section, and for single partners by `partnerTransports`:

```json
"ocpi": { "transport": "auto", "partnerTransports": { "DE-GDF": "https" } }
```

| `transport` | |
|---|---|
| `auto` | over the WebSocket or SSH connection where there is one, over HTTPS otherwise; the default |
| `https` | over HTTPS with a token alone, whatever connections there are |
| `websocketOrSSH` | over a WebSocket or SSH alone: without a connection nothing is sent, and what was missed is sent once there is one |

It says what this CSMS sends. What a partner sends is answered the way it came:
whether it may come is said by the connections and logins, and by the tokens
handed out. With `websocketOrSSH` there is no registration over HTTPS. OCPI
2.1.1 and 2.2.1 have no messages for all of this, and stay with HTTPS. Read once, at
the start.

An EMSP that connects to this CSMS is known by the name it signs in with. An EMSP
this CSMS connects to does not say who it is: name its party at the connection,
`"remoteNodeId": "DE-GDF"`, **Which node is there** on the page. It then gets what
the other partners get, and what it asks is answered. Where the connection names no
party, what comes over it is refused. The name is no login of this CSMS.

A card shown at a charging station - its OCPP Authorize - is decided on by the
tokens the partners pushed: accepted where a partner's token of that uid is
valid and allowed, and turned away with what the partner says of it otherwise,
blocked, expired or no credit. Where a token's whitelist asks for it, its
partner is asked at the moment the card is used - OCPI real-time
authorization, a POST to `{uid}/authorize` of the partner's tokens module -
and its answer is the station's: `NEVER` is always asked, and turned away as
Unknown where the partner cannot be asked; `ALLOWED_OFFLINE` is asked whenever
the partner can be, and decided by what it pushed where it cannot. The partner
is given ten seconds. A card no partner sent is asked of nobody: its uid is not
handed to partners it is not of. An EMSP connected to this CSMS over a
WebSocket or SSH of OCPI 2.2.1 or 2.3.0 - to the station port or the SSH
server, under a login that names its party, `DE-GDF` - is asked over that
line instead, as the OCPI message `AuthorizeToken`, in JSON or CBOR as the
line speaks it. The log says who was asked, how (`over HTTP`,
`over ocpi2.3.0cbor`) and what it answered, tagged `ocpi` and
`authorization`, with the last four characters of the card.

A station may start without asking first - by its cache, by its local list,
offline, or because it was told to with `remoteStart`. So the card its
TransactionEvent names is decided on in the same way, and the station is told
so in the answer: it stops, where the card is turned away. A partner is not
asked twice for one charge: a card accepted at that station within the last 15
minutes is asked of nobody again, but turned away where its partner pushed that
it is no longer valid. A card that ends a transaction is asked of nobody either.
A station where everybody may charge at a button (`NoAuthorization`), and one
that started on a charging ticket it checked itself, are answered `Accepted`.

A location of OCPI 2.3.0 is published with the charging stations that stand
there - `"stations": ["CS001", "CS002"]`, by the names they connect under -,
and they are kept in `ocpi/ocpi-2.3.0-stations-at-locations.json`, never in
what a partner is sent. The EVSE `n` of such a station is the EVSE `CS001-n` of
the location (EVSE ID `DE*GEF*ECS001*n`, where the name makes one), made when
the station first says how it stands, with a connector - a type 2 socket, three
phases of 230 V and 32 A - per connector it names. Its StatusNotifications are
the EVSE's status: Available is AVAILABLE, Occupied CHARGING, Reserved
RESERVED, Unavailable INOPERATIVE, Faulted OUTOFORDER. A new EVSE or connector
sends the whole location to every partner, a new status only a PATCH of the
EVSE - over the partner's line of OCPI where it is connected so (the messages
`PutLocation` and `PatchEVSE`), over HTTP otherwise. An `UNLOCK_CONNECTOR` of a
partner, over HTTP or its line, is an UnlockConnector of OCPP 2.1 to the
station: Unlocked is ACCEPTED, UnlockFailed FAILED, an ongoing transaction or
an unknown connector REJECTED, a station that does not answer in thirty seconds
TIMEOUT. Locations of 2.1.1 and 2.2.1 stay places on a map, and refuse
`stations`.


## Certificates, and where they live

Two sets of stores, because they face two different ways. What this CSMS
presents to the charging stations, and the chains it lets them in by, are its
charging station server's: `ocpp-server-keys/` and `ocpp-client-trust/`, the
Server certificates and the Accepted chains pages. Everything else it believes
is in the node's store below - WWCP_Node's `CertificateStore`, a directory of
files with an `index.json` beside them, in `certificates/` beside the
configuration file - and is addressed by a short handle rather than by a path.
The Certificate store and Identities pages manage it, and so do CSMSCLI's
`--import-certificate` and `--list-certificates`.

A CSMS keeps six of the node's eleven kinds, `CSMS.CertificateKinds`: the
vehicle's credentials are no business of the back end's, and neither is a
`clientRoot` - the clients of a CSMS are its charging stations, and they are
let in by the Accepted chains. A client root kept before stays in the index as
it was, switched on or off and under its label.

A **root** is what this CSMS believes. `tlsRoot` is for a server it connects
to - a time server, or a name server over TLS or HTTPS - and is believed beside
the roots of the machine it runs on, not instead of them. `v2gRoot`, `moRoot`
and `oemRoot` are ISO 15118's, for a station's chain, a contract's and a
provisioning chain. They are kept apart because one bag of roots would let an
OEM root vouch for a contract, and they are kept for what is to come: nothing
in this CSMS checks a chain against them yet. Any number of each may be
switched on at once, and all of them are believed.

A **server certificate** - `tlsServer` - is what a server this CSMS connects to
shows, kept so that the server can be held to it by its fingerprint, and never
with a private key, which would be that server's key in the wrong place. The
page shows these as a third group, what the CSMS *recognises*. A
`tlsIdentity` - who the CSMS is as a client - is kept as well, and nothing in
the CSMS uses it yet. A client identity is offered no listener; a CSMS keeps no
`tlsServerIdentity`, the node's kind for a listener of its own, since what it
shows the charging stations is its charging station server's. Any certificate
may be marked with a usage made up, for a configuration or code to name later.

One certificate may be kept as several kinds - a TLS root and a kind made up,
say. The store is looked after on two pages. **Certificate store** keeps
certificates alone, with no private key: the roots and the server
certificates; an upload there leaves a key in the box out, and says where it
goes.
**Identities** keeps who the CSMS is as a client, each with its key: the TLS
identities. Each page has three tabs: by usage, every certificate once, and the
upload, where certificates are pasted or files dropped and every one of them is
kept as every kind ticked.

A TLS root and a server certificate are told what they are for: the time
servers (`nts`), the name servers (`dns`), or - with nothing said - every use.
The page asks at the upload and again with **Uses**, because one root may vouch
for both, and a root kept for the name servers alone vouches for no time. What
a server is held to is said in its own entry, on the NTS and the DNS page,
where its dialog offers the ones kept for it.

The store holds private keys **unencrypted** - of these kinds only a
`tlsIdentity` has one: a PKCS#12 is opened with its password once, at import,
and written back without one. The file system is what guards them, and the
CSMS says so at every start and at every import. A file copied into the
directory by hand is adopted at the next start, or at once by
`POST /api/v1/certificates/reload`.

What holds a secret is for the account the CSMS runs under alone:
`ocpp-server-keys/`, `websocket-logins.json` with the stations' passwords and
`ocpi/` with the partners' tokens, beside the node's own `accounts/`, `logs/`,
`certificates/` and `ssh/`. On Unix that is 0700 for a directory and 0600 for a
file; on Windows an access control list of its own, nothing inherited from the
folder above, that grants this account, SYSTEM and the administrators - what a
folder at the root of a drive would otherwise grant every authenticated user.
What an earlier version left open is closed at the next start. A file system
that can do neither, a mounted share say, is a warning in the log, and the CSMS
runs all the same.

The Server certificates page has three tabs as well: the keys and their signing
requests, every certificate once by name or by fingerprint with the key it is
for, and an upload that takes any number of certificates in at once - renewals
for several keys, say - each under the key it belongs to, which the CSMS reads
from the certificate itself (`POST …/ocpp-server/certificates/inspect` and
`…/upload`). A private key that comes along in a file is left out of the box
and its certificate refused: the key is made here and never arrives.

The charging station server's keys and chains are kept whole. A change their
files cannot take is answered 500 with why, and what is in effect stays as it
was: a key whose files could not all be written - itself, its signing request
and its description - is taken away again, and so is a chain whose description
could not be written after its certificates. A certificate is written beside
the one it replaces and moved over it, and so is what is said of a chain when
it is renamed or switched on or off, so that a renewal or a change the disk
runs out in leaves what was there whole. A key or a chain is taken away whole
or not at all: its files are set aside, as `*.removed`, before any of them is
deleted, and put back where one of them cannot be - held open by somebody, as
Windows keeps a file then. A file that cannot be put back, or deleted once all
are aside, is left over under its `*.removed` name, which the next start does
not read, and said in the log.


## The stations' certificates, signed by a PKI

A charging station asks for a certificate with `SignCertificate`, OCPP 2.0.1
and 2.1, A02 and A03 - its own, which it signs in with at security profile 3,
or the SECC certificate of ISO 15118-2. The CSMS sends the CSR on to the EST
server of a PKI, RFC 7030 - the [PKI](https://github.com/OpenChargingCloud/PKI)
of OpenChargingCloud, or any other - and hands the certificate that comes back
to the station with `CertificateSigned`, with the CAs above it but the root:

```json
"certificateSigning": {
  "chargingStationCertificate": "https://pki.example.org/.well-known/est/stations",
  "v2gCertificate":             "https://pki.example.org/.well-known/est/secc",
  "chargingTicketCertificate":  "https://pki.example.org/.well-known/est/tickets",
  "apiKey":                     "<an API key of the PKI>",
  "renewDaysBefore":            30,
  "ocspResponders":             [ "http://ocsp.example.com/" ]
}
```

An address is where EST is, with its label: the CSR goes to its
`simpleenroll`, and the CAs come from its `cacerts`. A kind of certificate
without one is not signed, and the station is told so. The API key is that of
an account of the PKI that may sign certificates of servers and clients - the
`registrar` role of the PKI of OpenChargingCloud - and goes over HTTPS only, or
to the loopback address; plain HTTP to anywhere else is refused, since the key
and the certificates would travel in the clear. The PKI's TLS certificate is
judged as the name and the time servers' are: by the machine's roots and the
TLS roots of the certificate store for `pki`.

The station is answered at once - `Accepted`, or `Rejected` with why - and the
certificate follows once the PKI has signed it. A CSR whose signature does not
hold is rejected, and so is a station's own certificate for any common name but
the station's identity: a station would otherwise be signed a certificate to
sign in as another. A SECC certificate names the SECC, which the CSMS does not
know, and what it may be is the PKI's to say. One request of each kind for each
station at a time.

The certificate of a station's **station key** - the key it signs its challenge
to an app with before the app hands it a charging ticket ("Charging Tickets"
0.4, section 10.5) - is the `ChargingTicketCertificate`, a type of WWCP_OCPP
and not of OCPP: a station of OCPP 2.1 asks for it with that type, a station of
OCPP 1.6 with the `certificateType` of the security extension, and either is
sent it with that type. It goes to `chargingTicketCertificate`, a label of its
own at the PKI below the CPO's root, for `digitalSignature`; the app follows the
chain the station's challenge carries up to that root. Its common name is the
station id the station signs as - `DE*GEF*S2`, not the identity it connects
under -, and a CSR is rejected for the id of another CPO than the CSMS's
`countryCode` and `partyId`, for an id another station still holds such a
certificate for, and for a key other than of ECDSA P-256, as the challenge is
signed with ES256. It is renewed as every other certificate is: with
`TriggerMessage` of `SignChargingTicketCertificate`, a trigger of WWCP_OCPP,
and with `ExtendedTriggerMessage` of `SignChargePointCertificate` over OCPP
1.6, which has no other.

The **Certificate signing** page, and `GET` and `PUT`
`/api/v1/configuration/certificate-signing`, say where the CSRs go and what
became of the latest hundred: signed, rejected, not signed by the PKI, or not
taken by the station. The API key is never shown again, only whether there is
one; `PUT` changes what it names, removes what it sets to `null`, and keeps the
rest.

### Renewed before they run out

The CSMS keeps the certificate of each kind of each station it knows of in
`ocpp-station-certificates.json`, beside the configuration file: the one it had
signed and the station took, or the one a station signed in with at security
profile 3 - the later of the two where it knows both. A station whose
certificate runs out within `renewDaysBefore` days, 30 where nothing is said, is
asked with `TriggerMessage` for a `SignCertificate` of that kind, OCPP 2.0.1 and
2.1, A02: once it was accepted with its `BootNotification`, and every day while
it stays connected. Its CSR goes the way every other does, and the certificate
signed is the one known from then on. A station is asked once a day at most for
the same certificate, so that one that says no, or never sends its CSR, is
asked again the next day rather than at every reconnection; a kind of
certificate the CSMS sends to no PKI is not asked for at all. `0` is never.

A certificate is never renewed before half of its life is over: one that holds
for less than twice `renewDaysBefore` - ten days from a PKI, with the thirty of
the default - is renewed halfway, or every new certificate would be due the day
it was signed and the station asked for another every day. The page marks such
a certificate *halfway*. Of a certificate noted before its first day was kept,
only `renewDaysBefore` counts, until the station signs in with it again.

The page shows the certificates, until when they hold, from when they are
renewed, which are due, which stations are connected, and what each said when
it was last asked; **Renew now**, or
`POST /api/v1/configuration/certificate-signing/renew` with
`{ "station", "certificateType" }`, asks a connected station at once, whatever is
due - its first certificate, for a station that signs in with a password. It
answers what the station said, `409` where the station is not connected.
**Forget**, or
`DELETE /api/v1/configuration/certificate-signing/certificates/{station}/{certificateType}`,
has the CSMS forget a certificate, which is not renewed any more until the
station signs in with it again or is signed a new one; a station removed takes
its certificates with it.

### Whether a certificate is revoked

A station asks whether a certificate is revoked with `GetCertificateStatus`,
OCPP 2.0.1 and 2.1, M06 - above all the CAs of its SECC certificate, whose OCSP
answers it hands to the EV in ISO 15118-2, and which has no way to the OCSP
responder of the PKI but through the CSMS. The CSMS makes an OCSP request of
RFC 6960 of what the station names - the hashes of the issuer and the serial
number - sends it to the responder the station names, and hands the answer
back as it came, DER in Base64, for the station and the EV to judge by its
signature; one longer than the 18000 characters every station takes is not.

The responder is the station's word, and the CSMS asks it from inside its
network, so it asks only one on the host of an EST server above - at that
server's port, or at 80 or 443, as the OCSP responder of the PKI of
OpenChargingCloud is at `<its public address>/api/v1/pki/ocsp` - or one that
begins with an address of `ocspResponders`. Any other request, and one that is
no OCSP request, is answered `Failed`, as is one the responder does not answer
successfully. The **Certificate signing** page shows the latest hundred: the
station, the serial number, the responder, and what it said - good, revoked or
unknown - and until when.

Where the certificate revoked is the station's own - one the CSMS signed for
it, or one it signed in with, known by its serial number - the station is asked
for a new one at once, with `TriggerMessage`, and not when the old one would
run out.

### Root certificates on the stations

A station trusts what it is installed, by kind: the root above the CSMS's TLS
certificate, which it signs in to it by, the V2G root of ISO 15118, the roots of
mobility operators, of manufacturers and of OEMs. The **Station roots** page
keeps the roots the CSMS installs, in `ocpp-station-roots.json` beside the
configuration file - a CA that signed itself, of one of the kinds of
`InstallCertificate` - and installs them, OCPP 2.0.1 and 2.1, M05: on a station,
on every station connected, or, for a root marked as one every station is to
have, on every station that is accepted with its `BootNotification` and does
not have it. The new root of a rollover is on the stations that way before the
first certificate below it is.

**Take the roots of the PKI** adds the CAs the EST servers name in `cacerts`
that signed themselves: the one above the V2G certificates as the V2G root, and
the one above the CSMS's own TLS certificate as its root.

The page asks a station what it has, `GetInstalledCertificateIds`, M03, names
the roots of the CSMS among it, and deletes a certificate from it,
`DeleteCertificate`, M04. The latest hundred changes are shown, and logged.
Behind it, `/api/v1/configuration/station-roots`:

| | |
|---|---|
| `GET` | the roots, the stations connected, and the latest changes |
| `POST` | `{ "pem", "certificateType", "everywhere" }`: a root added |
| `POST .../from-pki` | the roots of the PKI added |
| `PUT .../{type}/{id}` | `{ "everywhere" }` |
| `DELETE .../{type}/{id}` | no longer installed; it stays where it is |
| `POST .../{type}/{id}/install` | `{ "station" }`: on that station, or on every one connected where none is named |
| `GET .../stations/{station}` | what the station has |
| `POST .../stations/{station}/delete` | `{ "certificateType", "hashAlgorithm", "issuerNameHash", "issuerKeyHash", "serialNumber" }` |

Reading is at the stations' permission, changing at the certificates'.

### Local controllers, gateways, and who may send in whose name

In the overlay network a frame names its sender itself - `[2, destination,
path, id, action, payload]` - and whom it names is whom the CSMS takes it for:
the station whose SSH key a `SignSSHKey` enrols, whose CSR a `SignCertificate`
has signed, whose transaction a `TransactionEvent` is. So every request and
every send message, JSON or binary, is taken only where the connection it came
over may send it in that name:

- the last hop of its path is the node that connection signed in as: a node
  that forwards a frame puts itself at the end of its path;
- a connection speaks for itself, and a local controller's or a gateway's
  login for the stations behind it. Whether a login is one of theirs is the
  operator's to say, as any station can connect in the overlay network and name
  itself the way to another: `localControllers <login> on|off` or
  `gateways <login> on|off`, "Local controller" or "Gateway" on the Station
  logins page, or `{"localController": true}` or `{"gateway": true}` in a
  `PUT /api/v1/configuration/ocpp-server/logins/{login}`, at `stations:edit`.
  To the CSMS a gateway is what a local controller is; it is marked as what
  it is so that the list, the log and a connection that connects to it say so. A
  login is the one or the other: marked as a gateway's it is no local
  controller's any more, and the other way round.

A frame that is not taken is dropped, unanswered - an answer would go to the
station it names - and the log says who sent what in whose name, and how to mark
a local controller nobody marked yet. In standard mode a frame names no path,
and the CSMS puts in the connection's, as it always did. A local controller
that connects in the overlay network - its default since 2026-11-12 - needs its
login marked here before what it forwards of its stations is taken.

### Key pins of the stations behind a local controller

A station behind a local controller may believe the controller by the key pin
of its server key rather than by a CA ("Key Pins and TLS 1.3 Raw Public Keys
for Local Controllers", sections 5.5 to 5.7). The CSMS hands it those pins in
a pin set: one `SetVariables` of the station's
`TLSClientController[<connection>]`, `ServerKeyPins` and a higher
`ServerKeyPinsVersion`, signed with the CSMS's signing key for pin sets. That
key is made once, on demand - `keyPins signer create`, or
`POST /api/v1/key-pins/signer` - kept for its owner in
`ocpp-pin-set-signing-key.json` beside the configuration file, and never made
anew; its public key, `keyPins signer`, is what a station is given as a pin set
signer at commissioning.

The CSMS learns which stations are behind which controller from their
`BootNotification`s, which come with the controller as their last hop where the
controller connects in the overlay network (`"networkingMode": "overlay"` in its
`csms` section), and keeps them in `ocpp-key-pins.json`, with the controller's
pins as last read and per station the endpoint the pins are for, the version
last sent and whether it was taken. The routes to those stations are put back
from it at the next start.

A controller's keys are read from its `EVQICtrlr[TLSServer]` as the Key Pins
Specification 0.2 has them (sections 7.2 and 9): `KeyPins` - every key of its
station port that has not ended, the one it presents first -, `ActiveKeyPin`,
and per key `KeyValidFrom`, `KeyValidUntil` and `KeyCreated` with the key pin
as the instance. The controller presents the newest key that is already valid,
by itself; `ActiveKeyPin` is read-only, and the CSMS changes which key is
presented only by writing a key's start or end.

The first controller a station comes through keeps it. Any node that connects in
the overlay network - a charging station as well as a controller - can name
itself the last hop of any station; a frame that names another node than the
station's controller moves nothing, and a `KeyPinLearned` sent up that way gets
no pin set: the log names who tried. A station that really moved is forgotten
by hand, `keyPins forget <station>`, and its next `BootNotification` notes it
behind the controller it comes through.

- A station that reports `KeyPinLearned` is handed the controller's pins as
  the controller reports them - those of every key that has not ended, the one
  it presents first - with the version above its own: the pin it learned is
  confirmed, or, where it is not the controller's, refused. Without a signing
  key nothing is sent, and the log says so.
- `keyPins rollover <controller> [grace]` rolls the controller over to its key
  whose start lies ahead (made at the controller: `serverKeys create from
  <time>`), as section 10.3 has it: every station is handed the pins of every
  key that has not ended and asked whether it has the next key's; only then is
  that key's start written to now (`KeyValidFrom`), from which the controller
  presents it, and the old key's end (`KeyValidUntil`) to the end of the grace
  period, 30 seconds unless given (`0`, `45s`, `5m`, `1h`). Once it has passed,
  every station is handed the pins of the keys left. A station without the next
  pin stops it before the start is written; where that start would come within
  a day, it is moved a day ahead, so that the controller does not present the
  key by itself before the station has its pin.
- `keyPins confirm <station|controller>` hands a station, or every station
  behind a controller that does not hold exactly them, the controller's pins
  now; `keyPins` and `keyPins show <controller>` list them.
- A local controller that reports `KeyPinLearned` on its own line - it trusts
  this CSMS on first use - learned a key this CSMS can name itself. Where the
  pin is the one of the key this CSMS presents at its charging station port,
  the controller is handed it at once, signed, for the endpoint it named.
  Where it is not - TLS ends at a proxy before this CSMS, or somebody answered
  in its place - or where this CSMS presents no key itself, nothing is sent:
  the pin is noted beside this CSMS's own and said in the log.
  `keyPins uplink <controller> <pin>[,<pin>...]` then hands the controller the
  pins named, once they were compared with the key of what ends TLS; a
  controller whose learned pin is not among them refuses the server it learned
  it of. `keyPins uplink <controller>` without pins hands this CSMS's own.
  The controller holds the signing key's public key as one of its pin set
  signers, as a station does.

Behind it, `/api/v1/key-pins`:

| | |
|---|---|
| `GET` | the signer's public key, this CSMS's own key pins, and every controller with its pins, its own line and its stations |
| `GET .../local-controllers/{controller}` | one of them |
| `POST .../local-controllers/{controller}/rollover` | `{ "graceSeconds" }`, optional: answered when done, 200, or 409 with what stopped it |
| `POST .../local-controllers/{controller}/uplink` | `{ "pins" }`, optional: a pin set for the controller's own line - this CSMS's own pins, or those given: 200, or 409 |
| `POST .../confirm/{station or controller}` | 200, or 409 |
| `DELETE .../stations/{station}` | a station that moved, forgotten behind its controller: 200; 404 where it was behind none |
| `GET .../signer` | the public key |
| `POST .../signer` | made: 201; 409 where there is one |

Reading is at the stations' permission; a pin set, a rollover, forgetting where
a station is and the signing key at the certificates'.

### Charging tickets the stations started on

A station checks a charging ticket of an EMSP by itself, offline, and starts on
it ("Charging Tickets" 0.4, section 10). The CSMS hears of it once the station
is online again: in OCPP 2.1 from the `TransactionEvent`, its idToken of the
type `ChargingTicket` - the ticket's id, 32 hexadecimal characters, lower case -,
the EMSP in its `additionalInfo` (`{"additionalIdToken": "DE*GDF", "type":
"EMSP"}`), the ticket and the start request in its `customData`; in OCPP 1.6
from the `StartTransaction`, whose idTag names the EMSP and the ticket in full,
`DE*GDF*` and the 32 characters of its id, or is the first 20 characters of
the id - and the same evidence in its `customData`, which OCPP 1.6 does not
know either. Every such transaction is kept in `charging-tickets/ticket-uses.json`
beside the configuration file, with its evidence, for 90 days after it ended.

- **The idTag of OCPP 1.6 that names the ticket in full** is 39 characters
  long, longer than the `CiString20` of OCPP 1.6 - on purpose: with the first
  20 characters alone, the first start of a ticket in OCPP 1.6 is no ticket's
  to the CSMS, and has no EMSP. Case does not matter. A station asks of it as
  of any card, and is told `Accepted` where no roaming partner took it as its
  card - the station checked the ticket, the CSMS has nothing to check it
  with -, but `Blocked` where it asks with `Authorize` and the ticket was
  started on already, elsewhere or here and ended; the transaction the ticket
  started at this station, while it runs, is not counted, as the ticket is
  shown again to stop it. A `StartTransaction` with it is `Accepted` whatever,
  as the station started already. Either answer expires at once, so that the
  station does not keep the ticket in its cache.

- **Section 10.9, a ticket started on twice.** One ticket in two transactions -
  at two stations, both offline - means its key was copied. The CSMS says so
  in the log, with every transaction, as soon as the second station reports,
  and each use names the others. An idTag of OCPP 1.6 of 20 hexadecimal
  characters may be a card's UID as well: it is a ticket's only where the full
  id of a ticket the CSMS knows begins with it, before or after, and never
  where the card was accepted as a roaming partner's token.
- **The EMSP is told.** The CSMS POSTs the ticket started on twice to
  `/api/v1/tickets/doubleUses` on the EMSP's own HTTP API, beside OCPI - at its
  versions URL without the `/ext/versions` it ends in, which keeps the path of a
  reverse proxy, and otherwise at its scheme, host and port -, with
  `Authorization: Token` and
  the token of OCPI the EMSP handed out, encoded as for OCPI: `{"ticketId",
  "emsp", "uses": [...]}`, each use with this operator's `countryCode` and
  `partyId`, the `locationId` and `evseUId` where the station stands at a
  location, `stationId`, `transactionId`, `start`, the `idTagShort` of OCPP 1.6
  and the `evidence`. It is told again with every further start. A report the
  EMSP does not take is sent again as a CDR is; one it cannot read (400), or of
  a ticket it did not issue (404), is not.
- **The charge detail record.** When the transaction ends it is a CDR of OCPI
  2.3.0, POSTed to the cdrs module of the EMSP that issued the ticket: its token
  of the type `APP_USER`, `uid` and `contract_id` the full id of the ticket
  (also for a transaction of OCPP 1.6), `auth_method` `WHITELIST`, the location
  the station stands at and the EVSE `{station}-{evse}` there, the cost by the
  tariff the connector names, settled as a charge on the payment page is - and
  none, said in its remark, where the connector names no tariff. A charge given
  another tariff while it ran (see below) has a charging period for each
  tariff, from the signed reading at its change, with its energy and time, and
  the CDR lists every tariff. One the EMSP
  does not take is sent again after 1, 5 and 30 minutes, 2 hours and then every
  6 hours, while it is kept. A station at no location of OCPI 2.3.0, or an EVSE
  without an EVSE ID of eMI3, is no CDR, and the use says why. The CDR is kept
  once in the store of the OCPI library, as a CPO's CDR is, under the party of
  its token: the EMSP is given it when it asks for its own.
- **What a station checks a ticket by** (section 10.11). Every EMSP peered over
  OCPI 2.3.0 is asked for its ticket issuers and its status list on its own
  HTTP API, beside OCPI, as for the report above: `GET /api/v1/tickets/issuers`
  and `GET /api/v1/tickets/status`. It is asked again within a quarter of the
  status lifetime it names - between 5 minutes and 6 hours, an hour where it
  names none -, and, where it is not reached, as a CDR is sent again. Its
  issuers are taken only where they name the EMSP as its party of OCPI: whose
  they are, the peering says; an issuer whose certificate is over is left out.
  The list goes on as the bytes the EMSP signed - its signature is the
  station's to check. Every station of OCPP 2.1 or 1.6 is given them with
  `SetTicketIssuers` and then `SetTicketStatus` when it registers, every
  station connected whenever they change, and one that did not take them the
  next time the EMSP is asked. An EMSP that is no longer a roaming partner is
  taken away: the stations it was given to are told it has no issuers left.
  What was taken is kept in `charging-tickets/ticket-issuers.json`, so that a
  station that registers after a restart is given it, though the EMSP is not
  reached.

Behind it, `/api/v1/charging-tickets`, at the permission to read the roaming:

| | |
|---|---|
| `GET .../uses` | every transaction of a ticket, without its evidence, and how many tickets were started on twice |
| `GET .../uses?twice=true` | the tickets started on twice, each with its transactions |
| `GET .../uses/{station}/{transactionId}` | one transaction, with its evidence and its CDR; 404 where it is not known |
| `GET .../issuers` | the ticket issuers and status lists of the EMSPs - without the certificates and the lists -, when each was asked and is asked again, why not where it was not reached, and the stations that took them |

### Transactions started with a partner's card

A transaction whose card was accepted as one of a roaming partner is a session
of OCPI 2.3.0 while it runs, and a charge detail record once it ended. It is
kept in `roaming-charges/card-charges.json` beside the configuration file, for
30 days after it ended.

- **Which transactions.** In OCPP 2.1 from the `TransactionEvent` that names
  the card - which need not be the first: a station that starts with the cable
  names its EVSE and its meter before the card is shown -, in OCPP 1.6 from the
  `StartTransaction`. A card that was turned away is no charge, and a card
  shown to a transaction paid for on the payment page or started with a
  charging ticket does not make it one.
- **The session** is `ACTIVE` from the start, told again at most once a minute
  while the station says what its meter reads, and `COMPLETED` at the end. A
  charge nothing was heard of for 30 days is `INVALID`, and no charge detail
  record. The partner of the card is told, and nobody else: over its line of
  OCPI, or with a `PUT` to its sessions module.
- **The charge detail record** names the session, the token as the partner
  pushed it, the location and the EVSE `{station}-{evse}` there, and the cost
  by the tariff the connector names - none, said in its remark, where it names
  no tariff. One the partner does not take is sent again as that of a charging
  ticket is, for 90 days.
- **How the card was decided on** is their `auth_method`: `AUTH_REQUEST` where
  the partner was asked at that moment, with its `authorization_reference`
  where it gave one, and `WHITELIST` where it was accepted by what the partner
  had pushed.
- **OCPI 2.3.0 only.** No other version knows here which charging station
  stands at which location. The card of a partner that is one of OCPI 2.2.1 or
  2.1.1 alone, or a station at no location, charges and is billed to nobody:
  the log says so, and the charge says why.
- **OCPP 1.6** `MeterValues` are taken only where they name the transaction.

Behind it, at the permission to read the roaming:

| | |
|---|---|
| `GET /api/v1/card-charges` | every charge, with its card, where its session stands and its CDR |
| `GET /api/v1/card-charges/{station}/{transactionId}` | one charge, with what its meter read until the CDR was taken; 404 where it is not known |

### Another tariff for a charge under way

A charge paid for on the payment page, or started with a charging ticket, can
be given another tariff while it runs, with ChangeTransactionTariff - of OCPP
2.1, or the message of the same name and content that OCPP 1.6 has here, its
status info as OCPP 1.6 has it (NetworkTimeStatusInfo):

- **By itself, only cheaper.** When a tariff of OCPI is added or changed, each
  charge under way whose EVSE now has a cheaper tariff is given it - a charge
  of a ticket, where its connector names a cheaper one. Cheaper
  means the same tariff at lower prices: the same elements, restrictions,
  dimensions and VAT, no price or step size higher and at least one lower, or a
  lower or dropped least price, or a lower or new most price. A dearer tariff,
  or one built differently, waits for the next charge.
- **By hand.** On the page *Charges under way*: each charge with its tariff,
  energy and cost so far, the tariffs it was given, those of a ticket marked
  as such (`paidBy` `ticket`, not `page`), and, for whoever may run
  the stations, a choice of the other tariffs in its currency and a *Change
  tariff* button. Behind it, `GET /api/v1/transactions` lists the charges and
  the tariffs, at the permission to read the stations, and
  `POST /api/v1/transactions/{station}/{transactionId}/tariff` with
  `{"tariffId": "..."}`, a tariff of OCPI 2.3.0 of this CSMS, gives one, at
  the permission to run the stations. It answers once the station has said
  whether it took the tariff:
  - 200 with `{"taken": true, "status": "Accepted"}` where it did;
  - 409 with why where it did not: the station's status, or `Unchanged`,
    `AlreadyAsked`, `OtherCurrency`, `OtherTaxes`, `NotConnected`
    or `NoAnswer`;
  - 404 where no such charge runs or there is no such tariff.
- **From the reading at the change.** The station has its meter sign a reading
  at once (OCMF `T`) and says so in a TransactionEvent with the trigger
  `TariffChanged` and the new tariff's id. The new tariff holds from that
  moment. If the meter signed no reading there, the energy around the change is
  not worked out. It is billed at the lower of the two prices and logged as a
  billing error, as for any change of price.
- **Settled tariff by tariff.** Each line of the settlement says which tariff
  priced it, and `tariffs` lists each with the moment it took over. The flat
  price is charged once, by the first tariff. A least price applies only where
  every tariff has one, and then the lowest of them. Of the most prices, the
  lowest applies. The page shows the tariff now in force. The CDR of a charge
  of a ticket has a charging period for each tariff, in the same order.

A station that refuses the tariff, or does not answer, keeps the charge at its
price, and the log says why. A station of OCPP 1.6 says no TransactionEvent
with the trigger `TariffChanged`: there the tariff holds from when it took
it, and the reading its meter signed at the change (OCMF `T`), within two
seconds of that, is where the energy is cut. Its signed value is read as the
OCA paper "Signed Meter Values in OCPP" (v1.0, 2025-02-10) has it for OCPP 1.6
- the `SignedMeterValueType` of OCPP 2.x as JSON, with the meter's public key
as `oca:base16:asn1:<hex>` in base64 (also taken over OCPP 2.1) -, so the
reading at the change is checked as over OCPP 2.1. A document that came
without its key - `PublicKeyWithSignedMeterValue` `Never`, or a plain OCMF
document - waits for it: the CSMS asks the station for `MeterPublicKey<n>`
(OCPP 1.6, the connector its EVSE) or `FiscalMetering`'s `PublicKey` at the
EVSE (OCPP 2.1) and settles the charge after the answer. Without one - no
answer within 30 seconds, or no key - it is billed at the lower price. The
display of each EVSE of a station of OCPP 1.6 is given its ad hoc tariff with
the `SetDefaultTariff` of OCPP 2.1 as a message of its own, by connector id, as
over OCPP 2.1 by EVSE: the meter signs a session with its tariff text (`TT`).

### Stations, local controllers and gateways the CSMS connects to

A charging station, a local controller or a gateway that cannot connect to the CSMS - behind a
firewall that lets nothing out, on a network only the back end reaches - is
connected to by it. OCPP stays as it is; only who opens the WebSocket is the other
way round: the station tells the CSMS that it started, and the CSMS asks. A
ChargingStationCLI and a LocalControllerCLI serve OCPP for that, where a
connection is written down there with **The other end connects** ticked.

What the CSMS connects to is written down on the **Connections** page, which is the
page a charging station and a local controller write their own connections
down on, with the same store beside the configuration file
(`connections/`), the same credentials on its tab **Credentials**, the
same client identities, key pins and connection test - and the same routes,
at the stations' permission: `GET` and `POST /api/v1/configuration/connections`,
`.../update`, `.../remove`, `.../test`, `/api/v1/configuration/authentications`
and `GET /api/v1/status/connections`. What is different for a CSMS:

- a connection leads to a **charging station**, a **local controller** or a
  **gateway**, and
  says **which node is there** (`"remoteNodeId"`): the name the CSMS speaks to
  it by, as a station that connects is known by the last part of its URL. The URL
  of a connection ends with the name the CSMS comes under at the other end -
  `wss://station7.example.org:9443/csms-01` - and that is the login of the
  credentials it signs in with, too: the WebSocket login of that name at the
  other end, which says what it is let in with;
- a local controller and a gateway are connected to in the overlay network
  (`X-OCPP-NetworkingMode: OverlayNetwork`), so that the stations behind it are
  reached through it, a charging station in the plain frame of OCPP. In the
  overlay network a controller sends an answer to the node that asked, by its
  name, and knows the CSMS by the name it came under. A controller of today
  learns the name it is asked with as well; an older one does not, and what
  the CSMS asks it then runs into its timeout. So the URL of a connection to a
  local controller or a gateway should end with the name the CSMS has in OCPP
  (`"ocpp": { "nodeId": ... }`): one that ends otherwise is connected to all the
  same, and warned of, in the log and with how the connection stands;
- it is connected to over `ws://` and `wss://` and in OCPP 2.1 alone, and nothing
  is written down here that connects to the CSMS: that is what the logins are for;
- the certificate a node connected to shows is judged for the use `stations` of the
  certificate store - a TLS root kept for it - or by the key pins of the
  connection.

**A node that is connected to is a login all the same.** The name a connection
leads to is a login under Logins and groups: where it is switched off, where a
local controller or a gateway is marked as one - and so may send in the name of the stations
behind it, over a line the CSMS made as over one that came in - and
where its group says what it may do. A connection to a login that is switched
off, or that says a local controller is there where the login says a station
or a gateway (or any other two of them), is not connected: nothing is tried,
and its state on the page says "not connected" and why;
a login switched off while its connection is up is let go of. `connections` on
the command line lists what the CSMS connected to beside what connected to it. The OCPP
messages over a line the CSMS made are logged as the ones of a station that
connected are, under the name the connection leads to and by the same
switches: `messages` and the window for their contents, in the `logging` of the
`webSocketServer` section.


## Running it

From the repository that has this one as a submodule
([CSMSCLI](https://github.com/OpenChargingCloud/CSMSCLI)):

```
dotnet run --project CSMSCLI
```

At the first start there are no accounts, so the CSMS makes one up - `root`,
under `accounts/` beside the configuration - and prints its password once:

```
  ┌─ First start: there were no accounts, so one was made up for you ─────────
  │  user      root
  │  password  QBDD77Lc7HseB-xORuuw8RpX
  │  It is shown here once and kept only as a hash. Write it down.
  └───────────────────────────────────────────────────────────────────────────
```

Then open http://127.0.0.1:2351/ and sign in. Signing in happens at Hermod's
HTTPExt API, mounted under `/ext` - the same door the charging station and the
local controller use.

Recommended for the first start: bring `root` your own SSH key, for the
command line over SSH -

```
dotnet run --project CSMSCLI -- --authorize-ssh-key root=C:\Users\you\.ssh\id_ed25519.pub
```

Without it, the first start makes up a key pair for `root` and prints its
private key once, below the password, from `-----BEGIN OPENSSH PRIVATE KEY-----`
to the END line, to be saved as a file only you can read. See
[CSMSCLI](https://github.com/OpenChargingCloud/CSMSCLI) for signing in with it.

Whoever signs in over SSH gets the command line of the CSMS, whichever program
runs it: the commands every node has, `syncNTS` among them, and beside them
what only a CSMS can be told - `stationKeys`, `stationQueryDNS`,
`stationSyncNTS`, `keyPins`, `localControllers`, `gateways`, `connections`,
`evTaler`, and `use`, which chooses a connected charging station for the
OCPP library's operator commands: `reset`, `remoteStart`, `changeAvailability`,
`getBaseReport` and the rest. Those need the role that may run the
stations, `cpo` or an administrator's (`stations:run`), and are asked for it
every time they run. They are this library's, in
`CSMS/CommandLine/`, and not the program's, so that a CSMS in the test
environment can be told the same as one run by CSMSCLI.

### SSH to a charging station, through the CSMS

A charging station that nothing reaches from outside is reached over SSH through
its CSMS, which is used as a jump host:

```
ssh -J admin@csms.example.org:22351 root@CP001
```

This is also `ProxyJump` in `~/.ssh/config`, or `ProxyCommand ssh -W %h:%p
admin@csms`. What happens:

- The CSMS asks the station with the OCPP message `OpenSSHTunnel` (2.1 and 1.6)
  for a tunnel.
- The station connects out to the CSMS's station port. It uses SSH over
  WebSocket, with the subprotocol `ssh.open.charging.cloud`, and its OCPP
  login.
- The CSMS relays the operator's channel to the tunnel.

SSH runs end to end. The host key that is checked is the station's, the account
that signs in is one of the station's, and the CSMS sees neither. The station
opens its tunnel only to the origin it speaks OCPP with, so its credentials go
nowhere else. Nothing is listened on but the station port.

Opening a tunnel takes `ssh-tunnels:run`, which only the administrators hold
unless the `roles` section says otherwise. A name the CSMS knows no station by
is refused, because the CSMS forwards no ports. So is a station that refuses
the tunnel, for example because its SSH server is off; the log says why.

Port 2351 and not 2348 or 2350: an OpenChargingCloud charging station uses 2348
and 2349 and a local controller 2350, and all three are routinely tried out on
the same bench.


## Building

`dotnet build` builds the frontend too: `CSMS.csproj` runs `npm ci` (only when
`Frontend/node_modules` is missing) and `npm run build` (only when something
changed under `Frontend/src`, or under `libs/WWCP_Node/Frontend/src`, which
holds what the web interface of every kind of node shares and is bundled in as
`@node/...`), then embeds every file of `Frontend/dist` as a manifest resource
named `cloud.charging.open.CSMS.HTTPRoot.<path>` - which is what Hermod's
`EmbeddedContentSource` reads and `MapSinglePageApplication` serves.

```
dotnet build                            the whole thing
dotnet build -p:SkipFrontendBuild=true  backend only, reusing the existing dist/ -
                                        and where there is none, no web interface
                                        at all, which is a warning and not an error
npm run watch     (in Frontend/)        rebuild the bundle as it is edited
npm run typecheck (in Frontend/)        tsc --noEmit
```

While editing the frontend, start the CSMS with `--frontend
libs/CSMS/CSMS/Frontend/dist` so that it serves the directory `npm run watch`
writes into: a reload in the browser then shows the change, without rebuilding
the C# side.


## The tests

```
dotnet test libs/CSMS/CSMSTests
```

They start real CSMSs and talk to them over HTTP the way the browser does: the
bundle is served, the sign-in works, a change to the name servers reaches both
the shared DNS client and the file, the log filters, the event stream delivers,
the certificate store is filled, told what a root is for and told again, and a
CSMS that is told to stop stops. That much every node has to answer alike, and
it is WWCP_Node's conformance suite, `NodeConformanceTests` in
`WWCP_Node_TestKit`, which `CSMSConformance` runs against a CSMS - see
[WWCP_Node's README](https://github.com/OpenChargingCloud/WWCP_Node#testing-a-kind-of-node).

The rest is what only a CSMS does: its charging station server, OCPI, its OCPP
identity, the roles and resources that are its own and the kinds its store
keeps. `CSMSAccessTests` reads the one permission every route of the API asks
for off the refusal an account in no role is given. What the node below does
on its own - the log, the clock and the time servers, the configuration file
and the node's sections of it, the start, the certificate store, the accounts'
roles and the ports - is tested in WWCP_Node's own `WWCP_Node_Tests`, against a
node of no particular kind, and not again here. What is left of it here is what a CSMS says: its
section of the file beside the node's, its OCPP identity and defaults, and the
first line of its log file.

Each test gets a CSMS of its own, on a port WWCP_Node_TestKit's `TestPorts`
hands out once in a test run, and with its own directory for what a CSMS
writes: its accounts, its configuration file, and beside that the stores of the
charging station server - so they neither fight with each other nor with a
CSMS somebody has running on 2351 while they work.

A port a test's own back end - a roaming partner - is started on is held
rather than found free: a `ClosedPort` of WWCP_Node_TestKit, bound and not
listening, so that no other test run on the same machine can be found there in
the moment between finding the port and using it. WWCP_Node_Tests asks it what
the tests stand on: refused, nobody else can listen on it, and handed over it
takes a back end.

**They never touch the network.** The configuration written before each CSMS is
built switches the time client off, which is what stops the clock check from
being scheduled at all, and the DNS client is asked what it is configured as -
or a name server on the loopback address that never answers, its port held for
as long as it is asked. A test suite that needs a name server to answer is a
test suite that fails on a train.


## The clock

`CSMS` takes a `TimeProvider` as its last constructor parameter and hands it to
everything of its own that asks what time it is: the timestamp of every log
entry, `CreatedAt`, the uptime the status resource reports, and the sessions -
through Hermod's `SessionStore`, which takes one too. The system clock by
default; an NTS-disciplined or a fake one where a test says so.

It is assigned first - by the node below, before the event log is built -
because the log stamps its entries with it: a clock set afterwards would leave
the log reading the system one, which is a log that cannot be held against
anything.

```csharp
sealed class FixedClock(DateTimeOffset Start) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = Start;
    public override DateTimeOffset GetUtcNow() => Now;
}

var clock = new FixedClock(new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero));
var csms  = new CSMS(TimeProvider: clock);

csms.Sessions.TryLogin("root", password, out var session);   // 1 live session
clock.Now = clock.Now.AddHours(13);                          // past the 12 hour idle timeout
var gone  = csms.Sessions.Count;                             // 0
```

**The clock is never set from NTS.** Every fifteen minutes the CSMS asks its time
servers what time it is, measures the difference and reports it - and leaves its
own clock exactly where it was. Everything connected to this CSMS is stamped
against this clock, so a jump backwards would put two meter readings out of order
in a record written somewhere else entirely, with nothing in it to say why.

**It asks a group, not a server.** The `nts` section names its groups of time
servers under `groups`, and the one it checks its clock against is the legal
one, `nts.groups.legal`. Its `servers` are a list, by default the PTB's four, of
which `minServers` - two - have to answer before the group has a time at all. One host being rebooted no longer leaves this CSMS without a
check, and two servers that agree catch what one server cannot: one that is
wrong rather than absent. What the check reports is what the servers that
answered and authenticated agree on, with a line for each of them, so a failure
says which of the four failed and how.

Every key of a group, and what it is when absent:

| Key | Default | |
|---|---|---|
| `enabled` | `true` | whether to ask at all |
| `servers` | the PTB's four | a list, see below |
| `minServers` | `2`, or all of them when fewer | how many must answer for the group to have a time |
| `maxDeviationSeconds` | `60` | how far apart they may be before it is written down |
| `hostname` | - | one server instead of a list |
| `ntsKEPort`, `ntpPort` | `4460`, `123` | for that one server |
| `timeoutSeconds` | `10` | per request |
| `checkEverySeconds` | `900` | how often the clock is checked |
| `errorLogging` | `5` | failed checks in a row before that is written down |
| `maxErrors` | `10`, `50` for "local" | failed checks in a row before what rests on the group is limited |
| `legalTimeAuthority` | - | who the operator says stands behind it |
| `legalTimeToleranceSeconds` | `1` | how far off the clock may be |
| `legalTimeMaxAgeSeconds` | `3600` | how old the last check may be |

Servers sharing a priority are **one band** and are asked together; a lower
priority is asked first. The four it asks by default share one, because they are
peers - putting them in separate bands would say something about them that is not
true. An entry may be a bare host name or an object saying more:
`{ "hostname": "time.local", "priority": 0, "ntsKEPort": 4460, "enabled": true }`.

Servers that disagree by more than `maxDeviationSeconds` are written down
rather than acted on. The disagreement belongs in the log, and the time is still a
time.

A group naming a single `hostname` and no list is a group of one server, held
to a quorum of one, and one asking two of it is refused. A list without `minServers` is held to two, as the default four are, or
to all of its servers when it has fewer switched on.

A group mentioning neither leaves the servers alone rather than quietly reducing
four to one - the switch on the NTS page sends nothing but `enabled` - and one
mentioning nothing but `minServers` or `maxDeviationSeconds` holds the servers the
CSMS already has to it. A quorum those servers could never reach is refused: at
the start, before anything is asked, and over the API, before anything is written
into the file. A new interval, and switching NTS off or on, reach a running check
at once.

A host name written back into the file carries the root label -
`ptbtime1.ptb.de.` - because that is the absolute form it was parsed into, and not
a stray character. What the CSMS prints for somebody to read drops it again.

A section with keys outside of `groups` - the flat `nts` section of the files
from before there were groups, `"nts": { "enabled": false }` say - is refused at
the start, with where they belong: `"nts": { "groups": { "legal": { "enabled":
false } } }`. A save never moves it into a group either; the file is left as it
was. No `nts` section at all, and `"nts": { }`, is the legal group of the PTB's
four. More groups - "local", say - are WWCP_Node's to describe, as is what
rests on each of them.

An entry of `dns.servers` is an address or a host name, as a string or as the
object the DNS page writes the list back in:

```json
{ "address": "9.9.9.9", "port": 853, "transport": "TLS", "queryTimeoutSeconds": 2 }
```

Without a port, the transport's own is used. `udp://9.9.9.9:53` is how the log and
the banner name a name server, and not a form the file takes: a file saying it is
refused at the start, and the page refuses it the same way, with the entry named.

`GET /api/v1/clock` is that measurement, and the one word it never
guesses is "legal": that needs a claim the operator wrote into
`nts.groups.legal.legalTimeAuthority`, a check against that very server, a recent one, and a
small difference. Any of those missing and the answer says `unverified` and names
which one in `why`.


## One server at a time

A time server, and a name server asked over TLS or HTTPS, can be held to a
certificate or a root, and the NTS and the DNS page are where that is said: a
server's dialog takes SHA-256 fingerprints one to a line, adds the one the
server showed last or one the certificate store keeps for it with a click, and
says what a mismatch comes to and whether the server is held to what it is
first believed with. Its row says what was made of its certificate the last
time - believed, used although it did not match, or refused, and why - what it
is held to, and when it showed another certificate than before. How a
certificate is judged, what trust on first use learns and what
`known-servers.json` remembers are the node's, and written down once in
[WWCP_Node's README](https://github.com/OpenChargingCloud/WWCP_Node#name-resolution-and-the-time).

Each server can be asked on its own, too. The NTS page tests one time server
step by step, down to the SHA-256 fingerprint of the certificate it showed -
`POST /api/v1/configuration/nts/test` with a `host` - and measures the clock
without stepping it. The DNS page asks the name servers the way everything in
the CSMS does, or one of them alone - `POST /api/v1/configuration/dns/query`
with a `server`, its place in the list counted from 0 - because the lookup
that fails for everybody is the one where somebody wants to know which server
is not answering. A place with no server at it is an answer that says so, and
something that is not a place is refused rather than read as "all of them".

The whole list goes to the CSMS at every save, so every server goes with what
it is held to, and the pages' `ntsServers.ts`, `dnsServers.ts` and `pins.ts` -
WWCP_Node's, since the DNS and NTS pages are every node's - are where that is
decided and tested: a list sent without the pins of the servers nobody touched
would let go of them, the ones learned on first use included. A name server
switched to a transport that shows no certificate lets go of its pins when it
is saved - the CSMS would refuse them - and its row says so first. Holding a
server to a fingerprint is `dns:edit` or `nts:edit`, with the rest of the
server, and so the CPO's: a pin cannot make the CSMS believe a certificate that
chains to nothing this machine or its store holds, and what goes into the store
stays the administrators'.

What a server learns on first use is written into its entry at the first key
exchange or handshake after a save - mostly with the NTS or DNS page still
open, and the list the page sends back was loaded before. So the pages send
every server they loaded with what they showed it held to as well, under
`pinsAsShown`: their next save keeps what was learned in between, and still
takes away a pin that was shown and removed there. WWCP_Node's conformance
suite asks it of both over the API, as of every kind of node - see "The tests".


## The log

Every entry carries a timestamp, a level (`debug`, `info`, `notice`, `warning`,
`error`, `critical`) and any number of tags (`http`, `ocpp`, `dns`, `nts`, `web`,
`auth`, `station`, ...). The Logs page filters on both - the level counts as a
tag, so `critical` and `ocpp` can be picked together. The log is the node's, and
so are its three listeners - the console, the file and the debug bridge; the
entries about the CSMS itself are tagged `csms`, and a day's file is
`csms-2026-09-25.log`.

Anything in the CSMS can write to it:

```csharp
csms.Log.Warning("A charging station was turned away.", "ocpp", "station");
```

What the libraries below write through Illias' `DebugX` lands there too, tagged
`trace` plus whatever the CSMS's own table, `CSMS.TraceTags`, recognises in the
text - OCPP and which side of it a line is about, rather than the vehicle's
ISO 15118 the node's default table leans towards. That works in a debug
build only: `Debug.WriteLine` carries `[Conditional("DEBUG")]`, so a release
build of those libraries compiles the calls away. `--no-trace` switches the
bridge off.

The entries are numbered and the number only ever grows. A browser loads a
snapshot from `/api/v1/logs`, which says how far it reaches, and then applies
everything newer from `/api/v1/events` - so a reconnect that replays a few cached
events costs bytes and nothing else.

The stream asks, before every entry it sends and at every heartbeat, whether
whoever opened it would still be let in. Once the session it was opened with
has ended - signed out, expired, or taken back with the account's others - the
stream ends too, without the entry, and the browser's next try is answered with
a 401. One opened with an API key ends the same way once the key is revoked or
has run out, and one opened with Basic auth once its password has changed: it
is asked about the password before every entry, as a new request with it is.
The stream, like every route that is not the charging station server's or
OCPI's, is the node's - see WWCP_Node's README, "The JSON API".

Three places keep it, because they answer different questions. The console
shows it to whoever started the CSMS, at the level they chose; the Logs page
keeps the last two thousand entries; and a `LogPath` handed to the constructor
writes every entry, down to the debug ones, into one file per UTC day below it.
CSMSCLI does that unless told `--no-log-file`, since the other two are gone with
the process. A file that cannot be written is said once on stderr, and the file
says how many entries it missed once it can be written again.

A program that reads commands on the same console hands the log a way to write
around the line being typed, so that an entry arriving mid-word neither lands
inside the command nor waits for it:

```csharp
csms.ShareConsoleWith(cli.WriteBlock);   // line off, entry whole, line back
```



## The OCPP log

The *OCPP log* page (`/ocpp-log`) shows every OCPP message this CSMS sent and
received, over every connection it has: the ones it opened and the ones that
were opened to it, over a WebSocket or over SSH, in OCPP 2.1 and in OCPP 1.6.
A message it only passes on is there twice, as it went over the wire: in from
the node that sent it, and out to the one it went on to - and the answer the
same way back.

A line is one message: the time, which way it went, the node at the other end,
what kind of message it is (`CALL`, `RESULT`, `ERROR`, `RESULT ERROR`, `SEND`),
the action and the JSON array itself. An answer carries no action of its own,
only the id of its request, so it is shown with the action of the request it
answers - which the CSMS remembers until the answer comes, apart for each node
at the other end and each direction, since both ends number their requests and
a node that passes a request on asks under an id of its own. Where it never saw
that request the action is a `?`. The node at the other end is the one the
connection was signed in as, or - for a connection of the CSMS's own that names
none - the description it was written down with. A click on a line unfolds the
array laid out, with a button that copies it as it went over the wire. The page
follows along live, and filters by what a message says, by direction, by node
and by errors alone, over what is already in the browser.

A message that went over the wire as CBOR - over `ocpp2.1cbor` or
`ocpp1.6cbor` - is shown as the JSON it stands for, and marked `CBOR`: the CBOR
edge turns what comes in into that JSON before the OCPP adapter takes it, and
what goes out is that JSON before it is turned into CBOR. Not shown is CBOR that
stands for no OCPP message at all, which the edge refuses before anything else
sees it, and a message of the binary format of the BinaryDataStreams extension.
A message that was never sent - no connection to go over, or one it could not
be written to - is not shown either: this is what went over the wire.

It is kept in memory and nowhere else: the last 2000 messages, the oldest
falling out as new ones come. It is not written to a file, a restart starts it
empty, and *Clear view* clears only what the page shows. This is a different
thing from the event log above, whose files keep every entry and whose last
2000 entries are only what the Logs page shows: an OCPP message carries
identification tokens, card numbers and meter readings - who charged, where and
how much - which is why the event log takes them in only for a window somebody
opened (`webSocketServer.logging.payloads`), and why this log is written nowhere.

For the same reason it is for whoever may change the station server -
`stations:edit` - which is what opening that window asks for: the page shows
nobody what they could not have switched into the event log themselves. The
menu offers it to them alone, and the node asks again on every request and,
for the live stream, before every message.

The JSON API has it as the event log is had - a snapshot, then the stream from
where it ends:

- `GET /api/v1/ocpp/messages?limit=&after=&peer=` - the newest `limit` messages
  (500 unless asked, at most 2000), oldest first; only those after the id
  `after`, and only those of one node at the other end with `peer`. With them
  `lastId`, `count`, `capacity` and every node seen in `peers`.
- `GET /api/v1/ocpp/messages/events` - Server-Sent Events, one `message` event
  per message.

A message is
`{ id, timestamp, direction, kind, ocppVersion, peer, messageId, action, message, encoding }`,
`direction` being `in` or `out`, `kind` one of `request`, `response`,
`requestError`, `responseError` and `send`, and `encoding` `json` or `cbor`.

## Who may open it

One answer, and it is Hermod's: the accounts of the **HTTPExt API** at `/ext`,
under `accounts/`, with every password kept as a PBKDF2-SHA256 PHC string and
never in the clear. Signing in happens there; this CSMS's own API only reads
what that door set.

What somebody may do comes from the groups they are in. Each group is one role,
under the same name, and a role is a list of permissions, each an operation on a
resource - written `dns:edit`. That is the model of every node, described in
[WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node) under "Who may sign
in"; the operations are `read`, `edit` and `run`, and the resources are the
node's `configuration`, `dns`, `nts` and `certificates` and the five a CSMS
adds: `stations`, the charging station server and which stations may sign in;
`locations`, the locations it publishes; `roaming`, who it is in OCPI and
the partners it is peered with; `commissioning`, a tool on its SSH server; and
`ssh-tunnels`, SSH to a charging station through it.

| Role | May |
|------|-----|
| `viewer` | read everything: `*:read` |
| `cpo` | that, and run the charging stations: change the name and time servers and ask them (`dns` and `nts`, `edit` and `run`), change the charging stations and the locations (`stations:edit`, `locations:edit`), and operate the stations over OCPP from the command line (`stations:run`) |
| `systemadmin` | everything this CSMS can be told, the certificates and the roaming included |

The viewer and the administrators are the node's, the CPO is the CSMS's - see
`CSMSAccess.cs`. The certificates and the roaming are the two resources only
the administrators may change: somebody who can add a certificate authority can
let in a charging station that nobody issued a password to, or make this CSMS
believe a time server nobody else would, and who this operator is peered with
is a contract with somebody else.

The `roles` section of `configuration.json` adds roles, or says differently what
one of them may do - and a role there that names a resource this CSMS does not
have stops the start, rather than quietly granting nothing:

```json
"roles": { "support": [ "dns:read", "stations:read" ] }
```

The groups are made at every start rather than only the first, because they are
this CSMS's vocabulary and not somebody's data: a group deleted by hand would
otherwise leave a role nobody could ever hold again. A group that is none of
these, and none the file names, grants nothing - a role this CSMS has never
heard of is a role it cannot enforce. Membership is asked of the groups on every
request rather than remembered at the sign-in, so taking somebody out of one
takes effect on their next request instead of at their next sign-in. The
permissions travel to the browser, spelt out resource by resource, so a page can
grey out what somebody may not do - a courtesy, not a lock: every request is
checked again on arrival.


## Your participation

This software is Open Source under the **Affero GPL 3.0 license**.
We appreciate your participation in this ongoing project, and your help to
improve it and the e-mobility ICT in general. If you find bugs, want to
request a feature or send us a pull request, feel free to use the normal
GitHub features to do so. For this please read the Contributor License
Agreement carefully and send us a signed copy or use a similar free and
open license.
