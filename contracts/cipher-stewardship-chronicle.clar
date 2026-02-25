;; cipher-stewardship-chronicle

;; ========================================
;; STATE VARIABLES
;; ========================================
(define-data-var global-record-counter uint u0)

;; ========================================
;; CONSTANT DEFINITIONS
;; ========================================
(define-constant SYSTEM_OVERSEER tx-sender)

(define-constant ERROR_RECORD_MISSING (err u301))
(define-constant ERROR_RECORD_DUPLICATE (err u302))
(define-constant ERROR_TEXT_CONSTRAINT (err u303))
(define-constant ERROR_VALUE_CONSTRAINT (err u304))
(define-constant ERROR_ACCESS_FORBIDDEN (err u305))
(define-constant ERROR_LOCATION_CONSTRAINT (err u306))
(define-constant ERROR_ACTION_RESTRICTED (err u307))
(define-constant ERROR_VISIBILITY_BLOCKED (err u308))
(define-constant ERROR_CREDENTIAL_MISMATCH (err u309))
(define-constant ERROR_ADDRESS_CONSTRAINT (err u310))
(define-constant ERROR_WATCHLIST_DUPLICATE (err u311))
(define-constant ERROR_WATCHLIST_MISSING (err u312))

;; ========================================
;; DATA STRUCTURE DECLARATIONS
;; ========================================

(define-map provenance-ledger
  { record-identifier: uint }
  {
    nomenclature: (string-ascii 64),
    custodian-address: principal,
    quantity-metric: uint,
    genesis-block: uint,
    territorial-code: (string-ascii 32),
    supplemental-data: (string-ascii 128),
    descriptor-collection: (list 10 (string-ascii 32))
  }
)

(define-map access-control-ledger
  { record-identifier: uint, inquirer-address: principal }
  { 
    clearance-flag: bool,
    grantor-address: principal,
    authorization-block: uint
  }
)

(define-map observer-registry
  { observer-address: principal, monitored-record: uint }
  {
    registration-block: uint,
    modification-block: uint
  }
)


;; ========================================
;; RECORD INITIALIZATION FUNCTION
;; ========================================

(define-public (initialize-provenance-record (nomenclature (string-ascii 64)) (quantity uint) (territory (string-ascii 32)) 
                                   (supplemental (string-ascii 128)) (descriptors (list 10 (string-ascii 32))))
  (let
    (
      (next-record-id (+ (var-get global-record-counter) u1))
    )
    (asserts! (> (len nomenclature) u0) ERROR_TEXT_CONSTRAINT)
    (asserts! (< (len nomenclature) u65) ERROR_TEXT_CONSTRAINT)
    (asserts! (> (len supplemental) u0) ERROR_TEXT_CONSTRAINT)
    (asserts! (< (len supplemental) u129) ERROR_TEXT_CONSTRAINT)
    (asserts! (> quantity u0) ERROR_VALUE_CONSTRAINT)
    (asserts! (< quantity u1000000000) ERROR_VALUE_CONSTRAINT)
    (asserts! (> (len territory) u0) ERROR_LOCATION_CONSTRAINT)
    (asserts! (< (len territory) u33) ERROR_LOCATION_CONSTRAINT)
    (asserts! (validate-descriptor-collection descriptors) ERROR_TEXT_CONSTRAINT)

    (map-insert provenance-ledger
      { record-identifier: next-record-id }
      {
        nomenclature: nomenclature,
        custodian-address: tx-sender,
        quantity-metric: quantity,
        genesis-block: block-height,
        territorial-code: territory,
        supplemental-data: supplemental,
        descriptor-collection: descriptors
      }
    )

    (map-insert access-control-ledger
      { record-identifier: next-record-id, inquirer-address: tx-sender }
      { 
        clearance-flag: true,
        grantor-address: tx-sender,
        authorization-block: block-height
      }
    )

    (var-set global-record-counter next-record-id)
    (ok next-record-id)
  )
)

;; ========================================
;; PERMISSION ADMINISTRATION FUNCTIONS
;; ========================================

(define-public (grant-visibility-clearance (record-identifier uint) (inquirer-address principal))
  (let
    (
      (ledger-entry (unwrap! (map-get? provenance-ledger { record-identifier: record-identifier }) ERROR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-identifier) ERROR_RECORD_MISSING)
    (asserts! (verify-custodian-authority record-identifier tx-sender) ERROR_ACCESS_FORBIDDEN)
    (asserts! (not (is-eq inquirer-address tx-sender)) ERROR_CREDENTIAL_MISMATCH)

    (map-set access-control-ledger
      { record-identifier: record-identifier, inquirer-address: inquirer-address }
      { 
        clearance-flag: true,
        grantor-address: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-visibility-clearance (record-identifier uint) (inquirer-address principal))
  (let
    (
      (ledger-entry (unwrap! (map-get? provenance-ledger { record-identifier: record-identifier }) ERROR_RECORD_MISSING))
      (clearance-entry (unwrap! (map-get? access-control-ledger { record-identifier: record-identifier, inquirer-address: inquirer-address }) ERROR_ACCESS_FORBIDDEN))
    )
    (asserts! (record-exists-check record-identifier) ERROR_RECORD_MISSING)
    (asserts! (verify-custodian-authority record-identifier tx-sender) ERROR_ACCESS_FORBIDDEN)
    (asserts! (not (is-eq inquirer-address tx-sender)) ERROR_CREDENTIAL_MISMATCH)

    (map-delete access-control-ledger { record-identifier: record-identifier, inquirer-address: inquirer-address })

    (if (verify-observer-enrollment record-identifier inquirer-address)
      (map-delete observer-registry { observer-address: inquirer-address, monitored-record: record-identifier })
      true
    )
    (ok true)
  )
)

;; ========================================
;; PROVENANCE MODIFICATION OPERATIONS
;; ========================================

(define-public (revise-provenance-metadata (record-identifier uint) (revised-nomenclature (string-ascii 64)) (revised-quantity uint) 
                                      (revised-territory (string-ascii 32)) (revised-supplemental (string-ascii 128)) 
                                      (revised-descriptors (list 10 (string-ascii 32))))
  (let
    (
      (ledger-entry (unwrap! (map-get? provenance-ledger { record-identifier: record-identifier }) ERROR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-identifier) ERROR_RECORD_MISSING)
    (asserts! (is-eq (get custodian-address ledger-entry) tx-sender) ERROR_ACCESS_FORBIDDEN)
    (asserts! (> (len revised-nomenclature) u0) ERROR_TEXT_CONSTRAINT)
    (asserts! (< (len revised-nomenclature) u65) ERROR_TEXT_CONSTRAINT)
    (asserts! (> (len revised-supplemental) u0) ERROR_TEXT_CONSTRAINT)
    (asserts! (< (len revised-supplemental) u129) ERROR_TEXT_CONSTRAINT)
    (asserts! (> revised-quantity u0) ERROR_VALUE_CONSTRAINT)
    (asserts! (< revised-quantity u1000000000) ERROR_VALUE_CONSTRAINT)
    (asserts! (> (len revised-territory) u0) ERROR_LOCATION_CONSTRAINT)
    (asserts! (< (len revised-territory) u33) ERROR_LOCATION_CONSTRAINT)
    (asserts! (validate-descriptor-collection revised-descriptors) ERROR_TEXT_CONSTRAINT)

    (map-set provenance-ledger
      { record-identifier: record-identifier }
      (merge ledger-entry { 
        nomenclature: revised-nomenclature, 
        quantity-metric: revised-quantity, 
        territorial-code: revised-territory, 
        supplemental-data: revised-supplemental, 
        descriptor-collection: revised-descriptors 
      })
    )
    (ok true)
  )
)

;; ========================================
;; CUSTODIAN TRANSFER PROCEDURES
;; ========================================

(define-public (transfer-custodianship (record-identifier uint) (successor-address principal))
  (let
    (
      (ledger-entry (unwrap! (map-get? provenance-ledger { record-identifier: record-identifier }) ERROR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-identifier) ERROR_RECORD_MISSING)
    (asserts! (verify-custodian-authority record-identifier tx-sender) ERROR_ACCESS_FORBIDDEN)
    (asserts! (not (is-eq successor-address tx-sender)) ERROR_CREDENTIAL_MISMATCH)
    (asserts! (validate-address-format successor-address) ERROR_ADDRESS_CONSTRAINT)

    (map-set provenance-ledger
      { record-identifier: record-identifier }
      (merge ledger-entry { custodian-address: successor-address })
    )

    (map-set access-control-ledger
      { record-identifier: record-identifier, inquirer-address: successor-address }
      {
        clearance-flag: true,
        grantor-address: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; INTERNAL VERIFICATION ROUTINES
;; ========================================

(define-private (validate-descriptor-token (token (string-ascii 32)))
  (and 
    (> (len token) u0)
    (< (len token) u33)
  )
)

(define-private (validate-descriptor-collection (collection (list 10 (string-ascii 32))))
  (and
    (> (len collection) u0)
    (<= (len collection) u10)
    (is-eq (len (filter validate-descriptor-token collection)) (len collection))
  )
)

(define-private (record-exists-check (record-identifier uint))
  (is-some (map-get? provenance-ledger { record-identifier: record-identifier }))
)

(define-private (verify-custodian-authority (record-identifier uint) (address-to-verify principal))
  (match (map-get? provenance-ledger { record-identifier: record-identifier })
    ledger-entry (is-eq (get custodian-address ledger-entry) address-to-verify)
    false
  )
)

(define-private (validate-address-format (target-address principal))
  (not (is-eq target-address 'ST000000000000000000002AMW42H))
)

(define-private (check-visibility-clearance (record-identifier uint) (inquirer-address principal))
  (match (map-get? access-control-ledger { record-identifier: record-identifier, inquirer-address: inquirer-address })
    clearance-entry (get clearance-flag clearance-entry)
    false
  )
)

(define-private (verify-observer-enrollment (record-identifier uint) (observer-address principal))
  (is-some (map-get? observer-registry { observer-address: observer-address, monitored-record: record-identifier }))
)

;; ========================================
;; PUBLIC QUERY INTERFACES
;; ========================================

(define-read-only (retrieve-clearance-status (record-identifier uint) (inquirer-address principal))
  (ok (check-visibility-clearance record-identifier inquirer-address))
)

;; ========================================
;; ADMINISTRATIVE OVERRIDE CAPABILITY
;; ========================================

(define-public (invoke-administrative-override (record-identifier uint) (successor-address principal) (rationale-statement (string-ascii 64)))
  (let
    (
      (ledger-entry (unwrap! (map-get? provenance-ledger { record-identifier: record-identifier }) ERROR_RECORD_MISSING))
    )
    (asserts! (is-eq tx-sender SYSTEM_OVERSEER) ERROR_ACCESS_FORBIDDEN)
    (asserts! (record-exists-check record-identifier) ERROR_RECORD_MISSING)
    (asserts! (validate-address-format successor-address) ERROR_ADDRESS_CONSTRAINT)
    (asserts! (> (len rationale-statement) u0) ERROR_TEXT_CONSTRAINT)
    (asserts! (< (len rationale-statement) u65) ERROR_TEXT_CONSTRAINT)
    (asserts! (not (is-eq successor-address (get custodian-address ledger-entry))) ERROR_CREDENTIAL_MISMATCH)

    (map-set provenance-ledger
      { record-identifier: record-identifier }
      (merge ledger-entry { custodian-address: successor-address })
    )

    (map-set access-control-ledger
      { record-identifier: record-identifier, inquirer-address: successor-address }
      {
        clearance-flag: true,
        grantor-address: SYSTEM_OVERSEER,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; CREDENTIAL VERIFICATION MECHANISM
;; ========================================

(define-public (authenticate-multilayer-access (record-identifier uint) (credential-token uint) (action-descriptor (string-ascii 32)))
  (let
    (
      (ledger-entry (unwrap! (map-get? provenance-ledger { record-identifier: record-identifier }) ERROR_RECORD_MISSING))
      (clearance-entry (unwrap! (map-get? access-control-ledger { record-identifier: record-identifier, inquirer-address: tx-sender }) ERROR_VISIBILITY_BLOCKED))
      (verification-hash (+ record-identifier block-height (get quantity-metric ledger-entry)))
    )
    (asserts! (record-exists-check record-identifier) ERROR_RECORD_MISSING)
    (asserts! (check-visibility-clearance record-identifier tx-sender) ERROR_VISIBILITY_BLOCKED)
    (asserts! (> (len action-descriptor) u0) ERROR_TEXT_CONSTRAINT)
    (asserts! (< (len action-descriptor) u33) ERROR_TEXT_CONSTRAINT)
    (asserts! (> credential-token u0) ERROR_CREDENTIAL_MISMATCH)
    (asserts! (is-eq (mod verification-hash u1000) (mod credential-token u1000)) ERROR_CREDENTIAL_MISMATCH)

    (map-set access-control-ledger
      { record-identifier: record-identifier, inquirer-address: tx-sender }
      (merge clearance-entry { authorization-block: block-height })
    )

    (ok verification-hash)
  )
)

;; ========================================
;; ACTIVITY DOCUMENTATION SYSTEM
;; ========================================

(define-public (document-interaction-event (record-identifier uint) (event-classification (string-ascii 32)) (event-narrative (string-ascii 96)))
  (let
    (
      (ledger-entry (unwrap! (map-get? provenance-ledger { record-identifier: record-identifier }) ERROR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-identifier) ERROR_RECORD_MISSING)
    (asserts! (check-visibility-clearance record-identifier tx-sender) ERROR_VISIBILITY_BLOCKED)
    (asserts! (> (len event-classification) u0) ERROR_TEXT_CONSTRAINT)
    (asserts! (< (len event-classification) u33) ERROR_TEXT_CONSTRAINT)
    (asserts! (> (len event-narrative) u0) ERROR_TEXT_CONSTRAINT)
    (asserts! (< (len event-narrative) u97) ERROR_TEXT_CONSTRAINT)

    (map-set access-control-ledger
      { record-identifier: record-identifier, inquirer-address: tx-sender }
      { 
        clearance-flag: true,
        grantor-address: tx-sender,
        authorization-block: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; STRUCTURAL VERIFICATION PROTOCOL
;; ========================================

(define-public (validate-structural-integrity (record-identifier uint))
  (let
    (
      (ledger-entry (unwrap! (map-get? provenance-ledger { record-identifier: record-identifier }) ERROR_RECORD_MISSING))
      (custodian-clearance (map-get? access-control-ledger { record-identifier: record-identifier, inquirer-address: (get custodian-address ledger-entry) }))
    )
    (asserts! (record-exists-check record-identifier) ERROR_RECORD_MISSING)
    (asserts! (verify-custodian-authority record-identifier tx-sender) ERROR_ACCESS_FORBIDDEN)
    (asserts! (is-some custodian-clearance) ERROR_VISIBILITY_BLOCKED)
    (asserts! (and (> (len (get nomenclature ledger-entry)) u0) (< (len (get nomenclature ledger-entry)) u65)) ERROR_TEXT_CONSTRAINT)
    (asserts! (and (> (get quantity-metric ledger-entry) u0) (< (get quantity-metric ledger-entry) u1000000000)) ERROR_VALUE_CONSTRAINT)
    (asserts! (and (> (len (get territorial-code ledger-entry)) u0) (< (len (get territorial-code ledger-entry)) u33)) ERROR_LOCATION_CONSTRAINT)
    (asserts! (and (> (len (get supplemental-data ledger-entry)) u0) (< (len (get supplemental-data ledger-entry)) u129)) ERROR_TEXT_CONSTRAINT)
    (asserts! (validate-descriptor-collection (get descriptor-collection ledger-entry)) ERROR_TEXT_CONSTRAINT)

    (ok true)
  )
)

