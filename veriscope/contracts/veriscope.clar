;; Minimal Verifiable Credential System
;; W3C-compatible credential issuance and verification

;; Error constants
(define-constant ERR-NOT-FOUND u404)
(define-constant ERR-UNAUTHORIZED u401)
(define-constant ERR-INVALID-PARAMS u400)
(define-constant ERR-ALREADY-EXISTS u409)
(define-constant ERR-EXPIRED u410)
(define-constant ERR-REVOKED u411)
(define-constant ERR-INACTIVE u412)

;; Data structures
(define-map credential-issuers
  { issuer-id: (string-ascii 64) }
  {
    issuer-name: (string-utf8 64),
    owner-address: principal,
    is-active: bool,
    registration-height: uint
  }
)

(define-map credential-schemas
  { schema-id: (string-ascii 64) }
  {
    schema-name: (string-utf8 64),
    issuer-ref: (string-ascii 64),
    field-list: (list 10 (string-ascii 32)),
    creation-height: uint
  }
)

(define-map issued-credentials
  { credential-id: (string-ascii 64) }
  {
    holder-id: (string-ascii 64),
    issuer-ref: (string-ascii 64),
    schema-ref: (string-ascii 64),
    content-hash: (buff 32),
    issuance-height: uint,
    expiry-height: (optional uint),
    current-status: (string-ascii 16)
  }
)

(define-map credential-holders
  { holder-id: (string-ascii 64) }
  {
    owner-address: principal,
    total-credentials: uint,
    registration-height: uint
  }
)

(define-map verification-records
  { record-id: uint }
  {
    verifier-address: principal,
    credential-ref: (string-ascii 64),
    verification-height: uint,
    verification-result: bool
  }
)

;; Counters
(define-data-var record-counter uint u0)

;; Core functions

;; Register issuer
(define-public (register-issuer (issuer-id (string-ascii 64)) (issuer-name (string-utf8 64)))
  (begin
    ;; Validate inputs
    (asserts! (and (> (len issuer-id) u7) (< (len issuer-id) u65)) (err ERR-INVALID-PARAMS))
    (asserts! (and (> (len issuer-name) u0) (< (len issuer-name) u65)) (err ERR-INVALID-PARAMS))
    (asserts! (is-none (map-get? credential-issuers { issuer-id: issuer-id })) (err ERR-ALREADY-EXISTS))
    
    ;; Create issuer
    (map-set credential-issuers
      { issuer-id: issuer-id }
      {
        issuer-name: issuer-name,
        owner-address: tx-sender,
        is-active: true,
        registration-height: block-height
      }
    )
    (ok issuer-id)
  )
)

;; Create schema
(define-public (create-schema 
                (schema-id (string-ascii 64))
                (schema-name (string-utf8 64))
                (issuer-ref (string-ascii 64))
                (field-list (list 10 (string-ascii 32))))
  (let ((issuer-data (unwrap! (map-get? credential-issuers { issuer-id: issuer-ref }) (err ERR-NOT-FOUND))))
    ;; Validate
    (asserts! (is-eq tx-sender (get owner-address issuer-data)) (err ERR-UNAUTHORIZED))
    (asserts! (get is-active issuer-data) (err ERR-INACTIVE))
    (asserts! (> (len field-list) u0) (err ERR-INVALID-PARAMS))
    (asserts! (is-none (map-get? credential-schemas { schema-id: schema-id })) (err ERR-ALREADY-EXISTS))
    
    ;; Create schema
    (map-set credential-schemas
      { schema-id: schema-id }
      {
        schema-name: schema-name,
        issuer-ref: issuer-ref,
        field-list: field-list,
        creation-height: block-height
      }
    )
    (ok schema-id)
  )
)

;; Register subject
(define-public (register-subject (holder-id (string-ascii 64)))
  (begin
    ;; Validate
    (asserts! (and (> (len holder-id) u7) (< (len holder-id) u65)) (err ERR-INVALID-PARAMS))
    (asserts! (is-none (map-get? credential-holders { holder-id: holder-id })) (err ERR-ALREADY-EXISTS))
    
    ;; Create subject
    (map-set credential-holders
      { holder-id: holder-id }
      {
        owner-address: tx-sender,
        total-credentials: u0,
        registration-height: block-height
      }
    )
    (ok holder-id)
  )
)

;; Issue credential
(define-public (issue-credential
                (credential-id (string-ascii 64))
                (holder-ref (string-ascii 64))
                (issuer-ref (string-ascii 64))
                (schema-ref (string-ascii 64))
                (content-hash (buff 32))
                (expiry-height (optional uint)))
  (let 
    ((issuer-data (unwrap! (map-get? credential-issuers { issuer-id: issuer-ref }) (err ERR-NOT-FOUND)))
     (schema-data (unwrap! (map-get? credential-schemas { schema-id: schema-ref }) (err ERR-NOT-FOUND)))
     (holder-data (unwrap! (map-get? credential-holders { holder-id: holder-ref }) (err ERR-NOT-FOUND))))
    
    ;; Validate
    (asserts! (is-eq tx-sender (get owner-address issuer-data)) (err ERR-UNAUTHORIZED))
    (asserts! (get is-active issuer-data) (err ERR-INACTIVE))
    (asserts! (is-eq (get issuer-ref schema-data) issuer-ref) (err ERR-UNAUTHORIZED))
    (asserts! (is-eq (len content-hash) u32) (err ERR-INVALID-PARAMS))
    (asserts! (is-none (map-get? issued-credentials { credential-id: credential-id })) (err ERR-ALREADY-EXISTS))
    
    ;; Validate expiration
    (match expiry-height
      exp-block (asserts! (> exp-block block-height) (err ERR-INVALID-PARAMS))
      true)
    
    ;; Issue credential
    (map-set issued-credentials
      { credential-id: credential-id }
      {
        holder-id: holder-ref,
        issuer-ref: issuer-ref,
        schema-ref: schema-ref,
        content-hash: content-hash,
        issuance-height: block-height,
        expiry-height: expiry-height,
        current-status: "active"
      }
    )
    
    ;; Update subject count
    (map-set credential-holders
      { holder-id: holder-ref }
      (merge holder-data { total-credentials: (+ (get total-credentials holder-data) u1) })
    )
    
    (ok credential-id)
  )
)

;; Revoke credential
(define-public (revoke-credential (credential-id (string-ascii 64)))
  (let 
    ((cred-data (unwrap! (map-get? issued-credentials { credential-id: credential-id }) (err ERR-NOT-FOUND)))
     (issuer-data (unwrap! (map-get? credential-issuers { issuer-id: (get issuer-ref cred-data) }) (err ERR-NOT-FOUND))))
    
    ;; Validate
    (asserts! (is-eq tx-sender (get owner-address issuer-data)) (err ERR-UNAUTHORIZED))
    (asserts! (is-eq (get current-status cred-data) "active") (err ERR-INVALID-PARAMS))
    
    ;; Revoke
    (map-set issued-credentials
      { credential-id: credential-id }
      (merge cred-data { current-status: "revoked" })
    )
    (ok true)
  )
)

;; Verify credential
(define-public (verify-credential (credential-id (string-ascii 64)) (verification-proof (buff 64)))
  (let 
    ((cred-data (unwrap! (map-get? issued-credentials { credential-id: credential-id }) (err ERR-NOT-FOUND)))
     (issuer-data (unwrap! (map-get? credential-issuers { issuer-id: (get issuer-ref cred-data) }) (err ERR-NOT-FOUND)))
     (record-id (var-get record-counter)))
    
    ;; Validate credential status
    (asserts! (is-eq (get current-status cred-data) "active") (err ERR-REVOKED))
    (asserts! (get is-active issuer-data) (err ERR-INACTIVE))
    (asserts! (is-eq (len verification-proof) u64) (err ERR-INVALID-PARAMS))
    
    ;; Check expiration
    (match (get expiry-height cred-data)
      exp-block (asserts! (< block-height exp-block) (err ERR-EXPIRED))
      true)
    
    ;; Record verification
    (map-set verification-records
      { record-id: record-id }
      {
        verifier-address: tx-sender,
        credential-ref: credential-id,
        verification-height: block-height,
        verification-result: true
      }
    )
    
    ;; Increment counter
    (var-set record-counter (+ record-id u1))
    (ok record-id)
  )
)

;; Deactivate issuer
(define-public (deactivate-issuer (issuer-id (string-ascii 64)))
  (let ((issuer-data (unwrap! (map-get? credential-issuers { issuer-id: issuer-id }) (err ERR-NOT-FOUND))))
    ;; Validate
    (asserts! (is-eq tx-sender (get owner-address issuer-data)) (err ERR-UNAUTHORIZED))
    (asserts! (get is-active issuer-data) (err ERR-INVALID-PARAMS))
    
    ;; Deactivate
    (map-set credential-issuers { issuer-id: issuer-id } (merge issuer-data { is-active: false }))
    (ok true)
  )
)

;; Read-only functions

(define-read-only (get-issuer (issuer-id (string-ascii 64)))
  (ok (unwrap! (map-get? credential-issuers { issuer-id: issuer-id }) (err ERR-NOT-FOUND)))
)

(define-read-only (get-schema (schema-id (string-ascii 64)))
  (ok (unwrap! (map-get? credential-schemas { schema-id: schema-id }) (err ERR-NOT-FOUND)))
)

(define-read-only (get-credential (credential-id (string-ascii 64)))
  (ok (unwrap! (map-get? issued-credentials { credential-id: credential-id }) (err ERR-NOT-FOUND)))
)

(define-read-only (get-subject (holder-id (string-ascii 64)))
  (ok (unwrap! (map-get? credential-holders { holder-id: holder-id }) (err ERR-NOT-FOUND)))
)

(define-read-only (get-verification (record-id uint))
  (ok (unwrap! (map-get? verification-records { record-id: record-id }) (err ERR-NOT-FOUND)))
)

(define-read-only (check-credential-status (credential-id (string-ascii 64)))
  (let ((cred-data (unwrap! (map-get? issued-credentials { credential-id: credential-id }) (err ERR-NOT-FOUND))))
    (if (not (is-eq (get current-status cred-data) "active"))
        (ok (get current-status cred-data))
        (match (get expiry-height cred-data)
          exp-block (if (>= block-height exp-block) (ok "expired") (ok "active"))
          (ok "active")))
  )
)

(define-read-only (is-issuer-active (issuer-id (string-ascii 64)))
  (let ((issuer-data (unwrap! (map-get? credential-issuers { issuer-id: issuer-id }) (err ERR-NOT-FOUND))))
    (ok (get is-active issuer-data))
  )
)

(define-read-only (credential-belongs-to-subject (cred-ref (string-ascii 64)) (holder-ref (string-ascii 64)))
  (let ((cred-data (unwrap! (map-get? issued-credentials { credential-id: cred-ref }) (err ERR-NOT-FOUND))))
    (ok (is-eq (get holder-id cred-data) holder-ref))
  )
)

(define-read-only (get-subject-credential-count (holder-id (string-ascii 64)))
  (let ((holder-data (unwrap! (map-get? credential-holders { holder-id: holder-id }) (err ERR-NOT-FOUND))))
    (ok (get total-credentials holder-data))
  )
)

(define-read-only (validate-issuer-control (issuer-ref (string-ascii 64)) (caller-address principal))
  (let ((issuer-data (unwrap! (map-get? credential-issuers { issuer-id: issuer-ref }) (err ERR-NOT-FOUND))))
    (ok (is-eq caller-address (get owner-address issuer-data)))
  )
)

(define-read-only (get-verification-counter)
  (ok (var-get record-counter))
)

(define-read-only (get-contract-info)
  (ok { version: "1.0.0", name: "Minimal-VC-System" })
)
