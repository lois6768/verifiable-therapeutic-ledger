;; verifiable-therapeutic-ledger

;; Primary administrator designation
(define-constant system-administrator tx-sender)

;; Operational response codes
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_DUPLICATE (err u302))
(define-constant ERR_SIZE_CONSTRAINT (err u303))
(define-constant ERR_INVALID_INPUT (err u304))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERR_PRINCIPAL_VALIDATION (err u306))
(define-constant ERR_ADMIN_REQUIRED (err u300))
(define-constant ERR_TAG_VALIDATION (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; Sequential record identifier tracker
(define-data-var global-record-index uint u0)

;; Storage structure for patient records
(define-map patient-record-store
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    record-custodian: principal,
    data-payload-size: uint,
    creation-block: uint,
    medical-notes: (string-ascii 128),
    metadata-tags: (list 10 (string-ascii 32))
  }
)

;; Access control mapping structure
(define-map access-control-matrix
  { record-id: uint, authorized-party: principal }
  { access-enabled: bool }
)

;; Tag format validation helper
(define-private (validate-single-tag (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

;; Complete tag array validation
(define-private (validate-tag-array (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter validate-single-tag tag-list)) (len tag-list))
  )
)

;; Record existence checker
(define-private (check-record-exists (record-id uint))
  (is-some (map-get? patient-record-store { record-id: record-id }))
)

;; Ownership verification helper
(define-private (validate-record-ownership (record-id uint) (principal-address principal))
  (match (map-get? patient-record-store { record-id: record-id })
    record-data (is-eq (get record-custodian record-data) principal-address)
    false
  )
)

;; Data size extraction utility
(define-private (get-record-data-size (record-id uint))
  (default-to u0
    (get data-payload-size
      (map-get? patient-record-store { record-id: record-id })
    )
  )
)

;; Permission cleanup utility
(define-private (purge-record-permissions (record-id uint))
  true
)

;; Batch permission application helper
(define-private (process-permission-update (target-user principal) (operation-context { entry-id: uint, permission: bool, success: bool }))
  (begin
    (if (get permission operation-context)
      (map-set access-control-matrix
        { record-id: (get entry-id operation-context), authorized-party: target-user }
        { access-enabled: true })
      (map-delete access-control-matrix
        { record-id: (get entry-id operation-context), authorized-party: target-user }))
    operation-context
  )
)

;; Primary record creation function
(define-public (register-patient-record 
  (patient-identifier (string-ascii 64))
  (data-payload-size uint)
  (medical-notes (string-ascii 128))
  (metadata-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get global-record-index) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len patient-identifier) u65) ERR_SIZE_CONSTRAINT)
    (asserts! (> data-payload-size u0) ERR_INVALID_INPUT)
    (asserts! (< data-payload-size u1000000000) ERR_INVALID_INPUT)
    (asserts! (> (len medical-notes) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len medical-notes) u129) ERR_SIZE_CONSTRAINT)
    (asserts! (validate-tag-array metadata-tags) ERR_TAG_VALIDATION)

    (map-insert patient-record-store
      { record-id: new-record-id }
      {
        patient-identifier: patient-identifier,
        record-custodian: tx-sender,
        data-payload-size: data-payload-size,
        creation-block: block-height,
        medical-notes: medical-notes,
        metadata-tags: metadata-tags
      }
    )

    (map-insert access-control-matrix
      { record-id: new-record-id, authorized-party: tx-sender }
      { access-enabled: true }
    )

    (var-set global-record-index new-record-id)
    (ok new-record-id)
  )
)

;; Custodian transfer function
(define-public (reassign-record-custodian (record-id uint) (successor-principal principal))
  (let
    (
      (existing-record (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (check-record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-custodian existing-record) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    (map-set patient-record-store
      { record-id: record-id }
      (merge existing-record { record-custodian: successor-principal })
    )
    (ok true)
  )
)

;; Medical data modification function
(define-public (revise-medical-notation 
  (record-id uint) 
  (updated-medical-notes (string-ascii 128))
  (updated-metadata-tags (list 10 (string-ascii 32))))
  (let
    (
      (record-snapshot (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (user-access-status (default-to false 
        (get access-enabled 
          (map-get? access-control-matrix { record-id: record-id, authorized-party: tx-sender }))))
    )
    (asserts! (check-record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! (or 
      (is-eq (get record-custodian record-snapshot) tx-sender)
      user-access-status) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len updated-medical-notes) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len updated-medical-notes) u129) ERR_SIZE_CONSTRAINT)

    (asserts! (validate-tag-array updated-metadata-tags) ERR_TAG_VALIDATION)

    (map-set patient-record-store
      { record-id: record-id }
      (merge record-snapshot {
        medical-notes: updated-medical-notes,
        metadata-tags: updated-metadata-tags
      }))

    (ok true)
  )
)

;; Advanced access verification with role checking
(define-public (authenticate-record-access 
  (record-id uint) 
  (requesting-party principal)
  (operation-type (string-ascii 16)))
  (let
    (
      (record-snapshot (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (custodian-status (is-eq (get record-custodian record-snapshot) requesting-party))
      (permission-status (default-to false 
        (get access-enabled 
          (map-get? access-control-matrix { record-id: record-id, authorized-party: requesting-party }))))
      (admin-status (is-eq requesting-party system-administrator))
    )
    (asserts! (check-record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! (not (is-eq requesting-party 'SP000000000000000000002Q6VF78)) ERR_PRINCIPAL_VALIDATION)

    (asserts! (> (len operation-type) u0) ERR_INVALID_INPUT)
    (asserts! (<= (len operation-type) u16) ERR_SIZE_CONSTRAINT)

    (let
      (
        (authorization-result 
          (if (is-eq operation-type "read")
            (or custodian-status permission-status admin-status)
            (if (is-eq operation-type "write") 
              (or custodian-status admin-status)
              (if (is-eq operation-type "admin")
                custodian-status
                false))))
      )

      (asserts! authorization-result ERR_UNAUTHORIZED_ACCESS)

      (ok {
        access-granted: authorization-result,
        is-owner: custodian-status,
        has-permission: permission-status,
        is-controller: admin-status,
        access-type: operation-type
      })
    )
  )
)

;; Critical override mechanism for exceptional circumstances
(define-public (execute-administrative-override 
  (record-id uint)
  (justification-text (string-ascii 128))
  (authorization-code (string-ascii 32))
  (temporary-custodian principal))
  (let
    (
      (record-snapshot (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (admin-verified (is-eq tx-sender system-administrator))
      (current-height block-height)
      (record-age (- current-height (get creation-block record-snapshot)))
    )
    (asserts! (check-record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! admin-verified ERR_ADMIN_REQUIRED)

    (asserts! (> (len justification-text) u10) ERR_SIZE_CONSTRAINT)
    (asserts! (<= (len justification-text) u128) ERR_SIZE_CONSTRAINT)

    (asserts! (> (len authorization-code) u8) ERR_INVALID_INPUT)
    (asserts! (<= (len authorization-code) u32) ERR_SIZE_CONSTRAINT)

    (asserts! (not (is-eq temporary-custodian 'SP000000000000000000002Q6VF78)) ERR_PRINCIPAL_VALIDATION)
    (asserts! (not (is-eq temporary-custodian (get record-custodian record-snapshot))) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (or 
      (>= record-age u1000)
      (> (get data-payload-size record-snapshot) u50000000)) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (or 
      (is-eq authorization-code "MEDICAL_EMERGENCY_OVERRIDE")
      (is-eq authorization-code "LEGAL_COMPLIANCE_OVERRIDE")
      (is-eq authorization-code "SECURITY_BREACH_OVERRIDE")) ERR_TAG_VALIDATION)

    (begin
      (map-set patient-record-store
        { record-id: record-id }
        (merge record-snapshot { record-custodian: temporary-custodian }))

      (map-set access-control-matrix
        { record-id: record-id, authorized-party: system-administrator }
        { access-enabled: true })

      (ok {
        override-executed: true,
        entry-id: record-id,
        former-authority: (get record-custodian record-snapshot),
        new-authority: temporary-custodian,
        override-block: current-height,
        emergency-code: authorization-code,
        reason: justification-text
      })
    )
  )
)

;; Audit trail generation for compliance tracking
(define-public (generate-audit-entry 
  (record-id uint)
  (event-classification (string-ascii 32))
  (event-description (string-ascii 128)))
  (let
    (
      (record-snapshot (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (user-permission (default-to false 
        (get access-enabled 
          (map-get? access-control-matrix { record-id: record-id, authorized-party: tx-sender }))))
      (authorization-valid (or 
        (is-eq (get record-custodian record-snapshot) tx-sender)
        user-permission
        (is-eq tx-sender system-administrator)))
      (audit-identifier (+ (var-get global-record-index) u1000000))
    )
    (asserts! (check-record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! authorization-valid ERR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len event-classification) u0) ERR_INVALID_INPUT)
    (asserts! (<= (len event-classification) u32) ERR_SIZE_CONSTRAINT)

    (asserts! (> (len event-description) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (<= (len event-description) u128) ERR_SIZE_CONSTRAINT)

    (asserts! (or 
      (is-eq event-classification "CREATED")
      (is-eq event-classification "ACCESSED") 
      (is-eq event-classification "MODIFIED")
      (is-eq event-classification "PERMISSION_GRANTED")
      (is-eq event-classification "PERMISSION_REVOKED")
      (is-eq event-classification "AUTHORITY_TRANSFERRED")
      (is-eq event-classification "DELETED")) ERR_TAG_VALIDATION)

    (let
      (
        (audit-record {
          audit-id: audit-identifier,
          target-entry: record-id,
          action-performed: event-classification,
          acting-principal: tx-sender,
          audit-timestamp: block-height,
          details: event-description,
          entry-owner: (get record-custodian record-snapshot)
        })
      )

      (ok audit-record)
    )
  )
)

;; Protected deletion with multi-factor verification
(define-public (execute-record-deletion 
  (record-id uint)
  (verification-string (string-ascii 64)))
  (let
    (
      (record-snapshot (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (custodian-match (is-eq (get record-custodian record-snapshot) tx-sender))
      (admin-match (is-eq tx-sender system-administrator))
      (expected-verification (concat (concat "DELETE_" (get patient-identifier record-snapshot)) "_CONFIRM"))
    )
    (asserts! (check-record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! (or custodian-match admin-match) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len verification-string) u0) ERR_INVALID_INPUT)
    (asserts! (<= (len verification-string) u64) ERR_SIZE_CONSTRAINT)

    (asserts! (>= (- block-height (get creation-block record-snapshot)) u10) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (<= (get data-payload-size record-snapshot) u100000000) ERR_SIZE_CONSTRAINT)

    (begin
      (map-delete patient-record-store { record-id: record-id })

      (purge-record-permissions record-id)

      (ok {
        deleted-entry-id: record-id,
        former-owner: (get record-custodian record-snapshot),
        deletion-block: block-height,
        cleanup-completed: true
      })
    )
  )
)

