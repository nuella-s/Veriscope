# Veriscope

**Overview**

Veriscope is a minimal verifiable credential system built to align with W3C standards for decentralized identity management. It enables credential issuers to create and manage verifiable credentials, subjects to receive and control them, and verifiers to authenticate their validity using cryptographic proofs on-chain.

**Core Features**

* **Issuer Registration**: Allows trusted entities to register as credential issuers with unique identifiers and controller principals.
* **Schema Management**: Issuers define credential schemas specifying the structure and attributes of credentials.
* **Subject Enrollment**: Subjects can register their identities and receive credentials linked to their unique IDs.
* **Credential Issuance**: Issuers can issue hashed credentials to registered subjects under specific schemas, with optional expiry times.
* **Verification Tracking**: Every credential verification attempt is logged with verifier details, timestamp, and success status.
* **Revocation Control**: Issuers can revoke previously issued credentials, instantly updating their on-chain status.
* **Status Checking**: Verifiers and subjects can query credentials to check if they are active, expired, or revoked.

**Key Data Maps**

* `issuers`: Stores registered issuers, their names, controllers, and activity status.
* `schemas`: Defines credential schemas associated with issuers.
* `subjects`: Tracks registered subjects and the count of credentials issued to them.
* `credentials`: Maintains credential details such as subject, issuer, schema, hash, issue date, expiry, and status.
* `verifications`: Logs credential verifications for traceability.

**Functions**

* `register-issuer`: Registers a new issuer and links it to the caller’s principal.
* `create-schema`: Defines a new credential schema for an active issuer.
* `register-subject`: Registers a new credential subject.
* `issue-credential`: Issues a credential to a subject with a schema reference and optional expiration.
* `revoke-credential`: Revokes an active credential, marking it as invalid.
* `verify-credential`: Validates a credential and logs the verification event.
* `deactivate-issuer`: Allows an issuer to deactivate its account.

**Read-Only Queries**

* Retrieve issuer, schema, subject, or credential information.
* Check credential ownership and status.
* View verification history and count.
* Confirm issuer activity and control validation.

**Version**
1.0.0
