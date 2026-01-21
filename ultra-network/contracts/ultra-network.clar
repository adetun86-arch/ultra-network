;; UltraNetwork - Professional Identity Verification System
;; A zero-knowledge credential platform for professional verification

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-unauthorized (err u103))
(define-constant err-invalid-proof (err u104))

;; Data Variables
(define-data-var platform-fee uint u100) ;; Fee in microstacks

;; Data Maps

;; Store credential proofs (hash-based)
(define-map credentials
    { credential-id: (buff 32) }
    {
        owner: principal,
        credential-hash: (buff 32),
        issuer: principal,
        issued-at: uint,
        expires-at: uint,
        is-active: bool
    }
)

;; Store reputation scores
(define-map reputation-scores
    { professional: principal }
    {
        total-score: uint,
        endorsement-count: uint,
        verification-count: uint,
        last-updated: uint
    }
)

;; Store endorsements (cryptographic attestations)
(define-map endorsements
    { endorsement-id: (buff 32) }
    {
        endorser: principal,
        endorsed: principal,
        skill-hash: (buff 32),
        timestamp: uint,
        weight: uint
    }
)

;; Trusted verifiers/institutions
(define-map trusted-verifiers
    { verifier: principal }
    { is-trusted: bool, added-at: uint }
)

;; Read-only functions

(define-read-only (get-credential (credential-id (buff 32)))
    (map-get? credentials { credential-id: credential-id })
)

(define-read-only (get-reputation (professional principal))
    (default-to 
        { total-score: u0, endorsement-count: u0, verification-count: u0, last-updated: u0 }
        (map-get? reputation-scores { professional: professional })
    )
)

(define-read-only (get-endorsement (endorsement-id (buff 32)))
    (map-get? endorsements { endorsement-id: endorsement-id })
)

(define-read-only (is-trusted-verifier (verifier principal))
    (default-to false
        (get is-trusted (map-get? trusted-verifiers { verifier: verifier }))
    )
)

(define-read-only (get-platform-fee)
    (var-get platform-fee)
)

;; Public functions

;; Submit a credential proof
(define-public (submit-credential 
    (credential-id (buff 32))
    (credential-hash (buff 32))
    (expires-at uint))
    (let
        (
            (issuer tx-sender)
            (current-block block-height)
        )
        ;; Check if credential already exists
        (asserts! (is-none (map-get? credentials { credential-id: credential-id })) err-already-exists)
        
        ;; Store the credential
        (map-set credentials
            { credential-id: credential-id }
            {
                owner: issuer,
                credential-hash: credential-hash,
                issuer: issuer,
                issued-at: current-block,
                expires-at: expires-at,
                is-active: true
            }
        )
        
        ;; Update verification count
        (update-reputation-verification issuer)
        
        (ok credential-id)
    )
)

;; Verify a credential (by trusted verifier)
(define-public (verify-credential 
    (credential-id (buff 32))
    (owner principal))
    (let
        (
            (credential (unwrap! (map-get? credentials { credential-id: credential-id }) err-not-found))
        )
        ;; Check if sender is trusted verifier
        (asserts! (is-trusted-verifier tx-sender) err-unauthorized)
        
        ;; Verify ownership
        (asserts! (is-eq (get owner credential) owner) err-unauthorized)
        
        ;; Update reputation
        (update-reputation-verification owner)
        
        (ok true)
    )
)

;; Create an endorsement
(define-public (create-endorsement
    (endorsement-id (buff 32))
    (endorsed principal)
    (skill-hash (buff 32))
    (weight uint))
    (let
        (
            (endorser tx-sender)
            (current-block block-height)
        )
        ;; Check endorsement doesn't exist
        (asserts! (is-none (map-get? endorsements { endorsement-id: endorsement-id })) err-already-exists)
        
        ;; Store endorsement
        (map-set endorsements
            { endorsement-id: endorsement-id }
            {
                endorser: endorser,
                endorsed: endorsed,
                skill-hash: skill-hash,
                timestamp: current-block,
                weight: weight
            }
        )
        
        ;; Update reputation of endorsed professional
        (update-reputation-endorsement endorsed weight)
        
        (ok endorsement-id)
    )
)

;; Revoke a credential
(define-public (revoke-credential (credential-id (buff 32)))
    (let
        (
            (credential (unwrap! (map-get? credentials { credential-id: credential-id }) err-not-found))
        )
        ;; Only owner or issuer can revoke
        (asserts! (or (is-eq tx-sender (get owner credential)) 
                     (is-eq tx-sender (get issuer credential))) 
                 err-unauthorized)
        
        ;; Update credential status
        (map-set credentials
            { credential-id: credential-id }
            (merge credential { is-active: false })
        )
        
        (ok true)
    )
)

;; Admin functions

;; Add trusted verifier
(define-public (add-trusted-verifier (verifier principal))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (map-set trusted-verifiers
            { verifier: verifier }
            { is-trusted: true, added-at: block-height }
        )
        (ok true)
    )
)

;; Remove trusted verifier
(define-public (remove-trusted-verifier (verifier principal))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (map-set trusted-verifiers
            { verifier: verifier }
            { is-trusted: false, added-at: block-height }
        )
        (ok true)
    )
)

;; Update platform fee
(define-public (set-platform-fee (new-fee uint))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (var-set platform-fee new-fee)
        (ok true)
    )
)

;; Private functions

;; Update reputation after verification
(define-private (update-reputation-verification (professional principal))
    (let
        (
            (current-rep (get-reputation professional))
            (new-score (+ (get total-score current-rep) u10))
            (new-count (+ (get verification-count current-rep) u1))
        )
        (map-set reputation-scores
            { professional: professional }
            {
                total-score: new-score,
                endorsement-count: (get endorsement-count current-rep),
                verification-count: new-count,
                last-updated: block-height
            }
        )
        true
    )
)

;; Update reputation after endorsement
(define-private (update-reputation-endorsement (professional principal) (weight uint))
    (let
        (
            (current-rep (get-reputation professional))
            (new-score (+ (get total-score current-rep) weight))
            (new-count (+ (get endorsement-count current-rep) u1))
        )
        (map-set reputation-scores
            { professional: professional }
            {
                total-score: new-score,
                endorsement-count: new-count,
                verification-count: (get verification-count current-rep),
                last-updated: block-height
            }
        )
        true
    )
)