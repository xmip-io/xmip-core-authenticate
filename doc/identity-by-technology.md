# Identity and security by technology

Where identity lives in each technology Xmip speaks, against the standards
that define it: what protects the channel, what a sender can present, and
where a standard leaves nothing to present. Which of these mechanisms Xmip
checks inward and presents outward is the capability's
[table of mechanisms](../README.md#the-mechanisms); this document is about
the standards.

ADR-0019 fixes the rule this document is sorted by
([clause 5](../../../../../doc/decision/ADR-0019-identity-parties-and-direction.md#5-identity-travels-on-both-layers)):

> Anything Xmip can read before Message creation is **transport** identity.
> Anything that requires the Message to exist is **message** identity.

Both may be present, either may be absent, and neither substitutes for the
other. This catalog exists so that a Receive Location's security
configuration is a lookup rather than an argument.

Every technology named here is declared in `architecture.toml`. Where a row
says *none*, that is a property of the standard and cannot be configured
away: the identity has to come from the other layer or from the
circumstance.

---

## 1. Transport layer

### File and file-like

| Technology | Channel | Mechanism | Standard |
| --- | --- | --- | --- |
| `file` | none | none | implied: path, the file system's access control list, owning account |
| `ftp` | none | `USER` and `PASS`, in the clear | RFC 959 |
| `ftp` (FTPS, FTP over TLS, Transport Layer Security) | TLS | password, or X.509 client certificate | RFC 4217 |
| `sftp` | SSH-2 (Secure Shell) transport | public key, password, keyboard-interactive, GSSAPI (Generic Security Service API) | RFC 4251–4254 |
| `webdav` | TLS | HTTP authentication, inherited | RFC 4918 |
| `smb` | SMB 3 (Server Message Block) encryption and signing | NTLM (NT LAN Manager), Kerberos | MS-SMB2 |
| `nfs` | RPCSEC_GSS | AUTH_SYS (a trusted user ID), Kerberos v5 | RFC 7530 (v4.0), RFC 8881 (v4.1), RFC 2203 |

`file` is the case that proves implied identity is still identity: nothing is
presented, and the path, the permissions and the account that could write there
are the evidence.

### HTTP family

| Technology | Channel | Mechanism | Standard |
| --- | --- | --- | --- |
| `http` | none | `Authorization` header, source address, or nothing | RFC 9110 section 11 |
| `http` over TLS | TLS, optional client certificate | as above, plus the certificate | RFC 8446 |
| `websocket` | TLS when `wss` | the opening handshake is HTTP, so HTTP authentication applies | RFC 6455 |

With TLS or without, the mechanisms are the same; only the channel differs.
The mechanisms themselves:

| Mechanism | Standard | Xmip module |
| --- | --- | --- |
| Basic | RFC 7617 | `xmip-core-authenticate-basic` |
| Digest | RFC 7616 | `xmip-core-authenticate-digest` |
| Bearer | RFC 6750 | `xmip-core-authenticate-bearer` |
| Negotiate, SPNEGO (the Simple and Protected GSSAPI Negotiation Mechanism) | RFC 4559 | `xmip-core-authenticate-kerberos` |
| Mutual TLS | RFC 8446; RFC 8705 for certificate-bound tokens | `xmip-core-authenticate-mutual-tls` |
| OAuth 2.0 | RFC 6749 | `xmip-core-authenticate-oauth2` |
| OpenID Connect | OpenID Connect Core 1.0 | `xmip-core-authenticate-oidc` |
| API key | no standard, a vendor's convention | `xmip-core-authenticate-api-key` |

API key is deliberately last. It is the only one in the list with no
specification behind it, and it should be treated as a shared secret in a
header rather than as authentication.

### Mail

| Technology | Channel | Mechanism | Standard |
| --- | --- | --- | --- |
| `smtp` | STARTTLS or implicit TLS | SASL (Simple Authentication and Security Layer) via `AUTH` | RFC 5321, RFC 3207, RFC 4954 |
| `imap` | STARTTLS or implicit TLS | SASL via `AUTHENTICATE` | RFC 9051, RFC 4959 |
| `pop3` | STARTTLS or implicit TLS | SASL, `USER` and `PASS`, APOP | RFC 1939, RFC 5034 |

Mail is the clearest everyday example of the two layers being wholly
independent: the submitting account and the claimed author are different
facts, which is the entire reason SPF (Sender Policy Framework), DKIM
(DomainKeys Identified Mail) and DMARC (Domain-based Message Authentication,
Reporting and Conformance) exist at the message layer:

| Mechanism | Proves | Standard |
| --- | --- | --- |
| SPF | the sending host is authorized for the envelope domain | RFC 7208 |
| DKIM | the message was signed by the claimed domain and is unaltered | RFC 6376 |
| DMARC | alignment between the two, plus policy and reporting | **RFC 9989**, which obsoleted RFC 7489 and RFC 9091 in May 2026 |

DMARC is worth the emphasis: it moved to Standards Track in 2026, and anything
citing RFC 7489 is now citing an obsoleted Informational document.

### Messaging and streaming

| Technology | Channel | Mechanism | Standard |
| --- | --- | --- | --- |
| `amqp` | TLS | SASL layer, part of the protocol | OASIS AMQP (Advanced Message Queuing Protocol) 1.0 |
| `rabbitmq` | TLS | SASL `PLAIN`, `EXTERNAL` for client certificates | AMQP 0-9-1 |
| `mqtt` | TLS | CONNECT user name and password, client certificate; MQTT 5 adds enhanced authentication | OASIS MQTT 3.1.1 and 5.0 |
| `kafka` | TLS, mutual TLS | SASL `PLAIN`, `SCRAM-SHA-256` and `-512`, `GSSAPI`, `OAUTHBEARER` | RFC 5802, RFC 7628 |
| `nats` | TLS | NKEY, a signed user JWT (JSON Web Token), token, user and password | NATS protocol |
| `activemq` | TLS | JAAS (Java Authentication and Authorization Service) realms, SASL | OpenWire, AMQP, STOMP |
| `ibm-mq` | TLS | CHLAUTH channel rules, CONNAUTH to LDAP (Lightweight Directory Access Protocol) or the operating system | IBM MQ |
| `msmq` | Windows integrated | Windows account, queue access control list | MS-MQMQ |
| `redis-streams` | TLS | `AUTH`, ACL users | RESP3 |

MQTT 5's enhanced authentication and Kafka's `OAUTHBEARER` are both the same
move: a messaging protocol admitting that a user name and password is not
enough, and borrowing SASL and OAuth rather than inventing a scheme.

**The broker's word for the sender** (ADR-0019, amendment 2026-10-31). A
broker delivers a message with a field naming who sent it — AMQP's
`user-id`, which RabbitMQ refuses unless it is the user the publishing
connection authenticated as; IBM MQ's `UserIdentifier`; SQS's `SenderId`,
which the service writes itself. The transport writes that field, the
broker's host under `broker`, and `broker.verified` only where its own
connection proved the broker. The `broker` identifier and authenticator,
both in every build, answer **vouched** where the transport says it proved
the broker and names it, and **claimed** otherwise:

| Transport | Field | What Xmip's connection proves | Verdict |
| --- | --- | --- | --- |
| `aws-sqs` over `https://`, signed | `SenderId` | the service's certificate for its host, and the Location's secret accepted | vouched |
| `aws-sqs` over `http://` | `SenderId` | nothing | claimed |
| `rabbitmq`, `amqp` | `user-id` | nothing: they speak no TLS yet | claimed |
| `ibm-mq` | `UserIdentifier` | nothing it vouches for: it writes no `broker.verified`, over TLS or not, and an application with context authority sets the field | claimed |

### Vendors' services

| Technology | Channel | Mechanism | Standard |
| --- | --- | --- | --- |
| `aws-s3`, `aws-sqs`, `aws-sns`, `aws-kinesis` | TLS | Signature Version 4 under an access key, an IAM (Identity and Access Management) role or an STS (Security Token Service) session | AWS Signature Version 4 |
| `azure-blob`, `azure-service-bus`, `azure-event-hubs`, `azure-event-grid` | TLS | Shared Key, a Shared Access Signature, a topic key, a Microsoft Entra ID token | Azure's REST documentation |
| `google-cloud-storage`, `google-pub-sub` | TLS | an OAuth 2.0 bearer token for a service account or a workload identity, HMAC (hash-based message authentication code) keys | Google's REST documentation |

Each proves the sender per request, by a signature over it or a token on
it, rather than once per session. There is no connection identity to
inherit, a distinction that matters when a Message's travel spans several
calls.

### Database

| Technology | Channel | Mechanism | Standard |
| --- | --- | --- | --- |
| `mssql` | TDS (Tabular Data Stream) encryption | Windows integrated, Kerberos, SQL login, Microsoft Entra ID | MS-TDS |
| `postgresql` | TLS | SCRAM-SHA-256 (Salted Challenge Response Authentication Mechanism), GSSAPI, certificate, LDAP | PostgreSQL's protocol; RFC 5802 |
| `mysql` | TLS | `caching_sha2_password`, `mysql_native_password`, certificate | MySQL's client/server protocol |
| `mariadb` | TLS | `mysql_native_password`, `ed25519`, certificate, PAM (Pluggable Authentication Modules) | MariaDB's protocol |
| `oracle` | TCPS (TLS), native network encryption | O5LOGON password (11g or 12c verifier), Kerberos, RADIUS, certificate | Oracle Net (TNS, TTC) |
| `db2` | TLS on the server's TLS port | user ID and password (security mechanism 3, under TLS); DRDA's encrypted mechanisms rest on anonymous Diffie-Hellman and are not spoken | The Open Group DRDA (Distributed Relational Database Architecture) |
| `sqlite` | none, it is a file | none | file system permissions |

`sqlite` belongs with `file`. There is no channel and no secret because
there is no connection; the identity is whoever could open the file.

### Industrial, embedded and low-level

| Technology | Channel | Mechanism | Standard |
| --- | --- | --- | --- |
| `opc-ua` | SecurityPolicy, X.509 application instance certificate | anonymous, user name, X.509, issued token | IEC 62541 |
| `modbus` | none in the base protocol | none | Modbus Application Protocol |
| `modbus` secure | TLS | X.509 with role extension | Modbus/TCP Security |
| `can-bus` | none | none; SecOC (Secure Onboard Communication) adds message authentication codes | ISO 11898, AUTOSAR SecOC |
| `serial` | none | none | implied: physical access |
| `tcp`, `udp` | none | none | RFC 9293 (obsoletes 793), RFC 768 |
| `unix-socket` | none | the peer's process and account, from the kernel | `SO_PEERCRED` |
| `named-pipe` | none | Windows impersonation, the caller's security identifier | MS-RPC |
| `mllp` | none | none | HL7 MLLP (Minimal Lower Layer Protocol) |

This block is why transport authentication cannot be assumed. OPC UA (Open
Platform Communications Unified Architecture) is the outlier that did it
properly — a certificate for the *application* and a separate token for the
*user*, which is the two-layer model built into a single industrial
protocol. Modbus and CAN bus have nothing, by design and by age, and
`unix-socket` and `named-pipe` carry an identity the kernel vouches for,
stronger than most presented secrets and never presented at all.

MLLP deserves its own note: it is a framing protocol with no security whatever,
carrying healthcare data. All of its identity is at the message layer, in
HL7's message header segment, MSH.

---

## 2. Message layer

Identity inside the payload, after Message creation.

| Representation | Identity carried | Standard |
| --- | --- | --- |
| `edi-edifact` | UNB S002 sender identification and qualifier, S003 recipient, S005 recipient reference or password | ISO 9735 |
| `edi-edifact` signed | AUTACK, integrity and authentication segments | ISO 9735-5/6/7 |
| `edi-x12` | ISA05–ISA08 sender and receiver qualifier and ID, ISA01–ISA04 authorization and security information | ASC X12.5 |
| `hl7-er7` | MSH-3 sending application, MSH-4 sending facility, MSH-8 security | HL7 v2.x |
| `xml` | XML Signature, XML Encryption | W3C XMLDSIG, RFC 3275 |
| `json` | JWS, JWE, JWT, JWK (JSON Web Signature, Encryption, Token, Key) | RFC 7515, 7516, 7519, 7517 |
| `multipart` | S/MIME 4.0, PGP/MIME | RFC 8551, RFC 3156 |
| `avro`, `protobuf`, `binary` | none native — identity belongs to the envelope or a wrapper | — |
| `csv`, `fixed-width`, `text`, `toml`, `yaml`, `form-urlencoded` | none | — |

The EDI (electronic data interchange) rows are the important ones. **X12's
ISA and EDIFACT's UNB carry identity but no cryptography** — they are
claims, not proof, and treating them as authentication is the classic
business-to-business mistake. They name the counterparty so a Message can
be routed and billed; proving it is the transport's job, or AS2's.

For contracts, `fhir` is the one that carries identity semantics of its own:
Provenance and Signature resources, and SMART on FHIR scopes layered on OAuth
2.0. The rest — `json-schema`, `xml-schema`, `openapi`, `wsdl`, `avro`,
`protobuf` — describe structure and say nothing about who sent it.

---

## 3. Logic layer

`xmip-core-logic-*` sits between the two, and SOAP is where the industry put
message-layer security first.

| Technology | Security | Standard |
| --- | --- | --- |
| `soap` | WS-Security: UsernameToken, X.509 Token Profile, SAML Token Profile; WS-Trust, WS-SecureConversation, WS-SecurityPolicy | OASIS WSS 1.1 |
| `grpc` | TLS and mutual TLS for the channel, a per-call token in metadata, usually an OAuth 2.0 bearer token or a JWT | gRPC |
| `http-api` | OAuth 2.0, OpenID Connect, API keys, HTTP Message Signatures | RFC 6749, RFC 9421 |

RFC 9421 is worth attention. It signs selected HTTP headers *and* the body,
which places it deliberately across the line this document draws — it is read
before Message creation, so Xmip treats it as transport identity, but what it
proves is integrity of the content.

---

## 4. AS2 and AS4

**AS2** (Applicability Statement 2, RFC 4130;
`draft-ietf-ediint-rfc4130bis` is the text to track) is the single cleanest
example of this document's whole argument: HTTPS for the channel, S/MIME
for the sender, X12 or EDIFACT identifiers for the counterparty, and a
signed MDN (Message Disposition Notification) proving receipt. Four facts,
four layers, none redundant. **AS4** (the OASIS ebMS 3.0 AS4 profile) is
the same argument in European public procurement and energy. A transport
that depends on the message layer looks like a layering violation and is
not one: AS2's signing *is* S/MIME over MIME parts, and AS4's *is*
WS-Security over SOAP, which is why each declares the dependency in
`architecture.toml` rather than leaving it to be inferred
([repository-model.md section 4](../../../../../doc/architecture/repository-model.md#4-dependency-rules)).

## 5. Alignment

Where a technology carries identity on both layers, the two may disagree,
and ADR-0019
[clause 7](../../../../../doc/decision/ADR-0019-identity-parties-and-direction.md#7-disagreement-is-configured-alignment-not-precedence)
rules that this is configured alignment rather than precedence — DMARC's
structure, applied to the estate. AS2 is the case that needs it: the
transport certificate names the value-added network that relayed it,
`ISA06` names the counterparty, and both are true. The clause says how a
Receive Location sets it and why the default is `none`: the technologies in
this catalog that carry two identities are overwhelmingly the relaying ones.

No Receive Location can set it yet: every node runs the default, recording
both identities and comparing neither (open problem 302).

---

## 6. The specification a module implements

The specification each module implements against is the `specification`
field of its entry in `architecture.toml`;
[repository-model.md section 5b](../../../../../doc/architecture/repository-model.md#5b-what-a-technology-repository-implements)
says what naming one promises, and what it does not.

---

## Provenance

RFC numbers were verified against `rfc-editor.org` and the Datatracker of
the IETF (Internet Engineering Task Force) on 2026-08-25, not quoted from memory. Two were wrong before checking: DMARC
is RFC 9989, not RFC 7489, and TCP is RFC 9293, which collected RFC 793 and
its seven updating RFCs into one specification in 2022.

Where a technology is governed by ISO, OASIS, IEC, HL7 or ASC X12 rather than
the IETF, the body is named instead of an RFC. Those were not independently
verified and are the rows most worth a second look: `edi-edifact` (ISO 9735),
`edi-x12` (ASC X12.5), `opc-ua` (IEC 62541), and the OASIS families for AMQP,
MQTT and WS-Security.
