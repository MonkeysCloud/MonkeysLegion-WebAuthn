<?php

declare(strict_types=1);

/**
 * MonkeysLegion WebAuthn v1
 *
 * @package   MonkeysLegion\WebAuthn
 * @author    MonkeysCloud <jorge@monkeys.cloud>
 * @license   MIT
 *
 * @requires  PHP 8.4
 */

namespace MonkeysLegion\WebAuthn\Service;

use MonkeysLegion\WebAuthn\Contract\ChallengeStorageInterface;
use MonkeysLegion\WebAuthn\Contract\CredentialRepositoryInterface;
use MonkeysLegion\WebAuthn\Crypto\CborDecoder;
use MonkeysLegion\WebAuthn\Crypto\CoseKeyParser;
use MonkeysLegion\WebAuthn\DTO\CreationOptions;
use MonkeysLegion\WebAuthn\DTO\PublicKeyCredentialSource;
use MonkeysLegion\WebAuthn\DTO\RelyingParty;
use MonkeysLegion\WebAuthn\DTO\RequestOptions;
use MonkeysLegion\WebAuthn\DTO\UserEntity;
use MonkeysLegion\WebAuthn\Enum\AttestationConveyance;
use MonkeysLegion\WebAuthn\Enum\AuthenticatorAttachment;
use MonkeysLegion\WebAuthn\Enum\CoseAlgorithm;
use MonkeysLegion\WebAuthn\Enum\ResidentKey;
use MonkeysLegion\WebAuthn\Enum\UserVerification;
use MonkeysLegion\WebAuthn\Exception\ChallengeExpiredException;
use MonkeysLegion\WebAuthn\Exception\InvalidAssertionException;
use MonkeysLegion\WebAuthn\Exception\InvalidAttestationException;

/**
 * WebAuthn/FIDO2 service — full registration and authentication flow.
 *
 * SECURITY:
 * - Challenges use CSPRNG (32 bytes)
 * - Single-use challenges via ChallengeStorageInterface
 * - RP ID validation prevents phishing
 * - Sign count verification detects cloned authenticators
 * - Attestation object fully parsed and verified
 *
 * Uses PHP 8.4: property hooks.
 */
final class WebAuthnService
{
    private readonly CborDecoder $cbor;
    private readonly CoseKeyParser $coseKey;

    /** Maximum credential ID length per WebAuthn spec (§6.4.1.2). */
    private const MAX_CREDENTIAL_ID_LENGTH = 1023;

    // ── Property Hooks ─────────────────────────────────────────

    /** Relying party identity. */
    public RelyingParty $rp {
        get => $this->_rp;
    }
    private RelyingParty $_rp;

    /** Cached expected origin (https://{rp.id}) built once for constant-time comparison. */
    private readonly string $expectedOrigin;

    public function __construct(
        RelyingParty $rp,
        private readonly CredentialRepositoryInterface $credentials,
        private readonly ChallengeStorageInterface $challenges,
        /** @var list<CoseAlgorithm> */
        private readonly array $algorithms = [CoseAlgorithm::ES256, CoseAlgorithm::RS256],
        private readonly int $challengeTtl = 300,
        private readonly int $timeout = 60000,
        /** @var list<string> Additional allowed origins (e.g. http://localhost:3000 for dev). */
        private readonly array $allowedOrigins = [],
    ) {
        $this->_rp            = $rp;
        $this->expectedOrigin = "https://{$rp->id}";
        $this->cbor           = new CborDecoder();
        $this->coseKey        = new CoseKeyParser();
    }

    // ── Registration Flow ──────────────────────────────────────

    /**
     * Step 1: Generate registration options for navigator.credentials.create().
     *
     * SECURITY: Challenge is CSPRNG, stored single-use, bound to user.
     */
    public function generateRegistrationOptions(
        UserEntity $user,
        ?AttestationConveyance $attestation = null,
        ?AuthenticatorAttachment $attachment = null,
        ?ResidentKey $residentKey = null,
        ?UserVerification $userVerification = null,
    ): CreationOptions {
        $challenge = random_bytes(32);

        // Store challenge bound to user
        $this->challenges->store(
            "reg:{$user->id}",
            $challenge,
            $this->challengeTtl,
        );

        // Exclude already-registered credentials
        $existing = $this->credentials->findByUserHandle($user->id);
        $excludeIds = array_map(
            fn(PublicKeyCredentialSource $c) => $c->credentialId,
            $existing,
        );

        return new CreationOptions(
            rp: $this->_rp,
            user: $user,
            challenge: $challenge,
            algorithms: $this->algorithms,
            timeout: $this->timeout,
            attestation: $attestation ?? AttestationConveyance::None,
            authenticatorAttachment: $attachment,
            residentKey: $residentKey ?? ResidentKey::Preferred,
            userVerification: $userVerification ?? UserVerification::Preferred,
            excludeCredentials: $excludeIds,
        );
    }

    /**
     * Step 2: Verify the registration response from the client.
     *
     * SECURITY: Full attestation verification.
     * - Validates challenge (single-use)
     * - Parses authenticatorData + attestation object
     * - Extracts and validates the public key
     * - Verifies RP ID hash
     * - Checks user-present and user-verified flags
     * - Validates credential ID length (max 1023 bytes)
     * - Prevents duplicate credential registration
     *
     * @param array<string, string> $response Client response with:
     *   - clientDataJSON (base64url)
     *   - attestationObject (base64url)
     *   - id (base64url credential ID)
     *
     * @throws ChallengeExpiredException
     * @throws InvalidAttestationException
     */
    public function verifyRegistration(
        string $userHandle,
        array $response,
        ?UserVerification $userVerificationRequirement = null,
    ): PublicKeyCredentialSource {
        // 1. Consume the challenge
        $expectedChallenge = $this->challenges->consume("reg:{$userHandle}");
        if ($expectedChallenge === null) {
            throw new ChallengeExpiredException('Registration challenge not found or expired.');
        }

        // 2. Decode clientDataJSON
        $clientDataJson = $this->decodeBase64Url($response['clientDataJSON'] ?? '');
        $clientData     = json_decode($clientDataJson, true, 16, JSON_THROW_ON_ERROR);

        // 3. Validate client data
        if (($clientData['type'] ?? '') !== 'webauthn.create') {
            throw new InvalidAttestationException('Invalid client data type.');
        }

        $receivedChallenge = $this->decodeBase64Url($clientData['challenge'] ?? '');
        if (!hash_equals($expectedChallenge, $receivedChallenge)) {
            throw new InvalidAttestationException('Challenge mismatch.');
        }

        // Validate origin (timing-safe)
        if (!$this->isOriginAllowed($clientData['origin'] ?? '')) {
            throw new InvalidAttestationException(
                "Origin mismatch. Expected: {$this->expectedOrigin}.",
            );
        }

        // 4. Decode attestation object (CBOR)
        $attestationObjectRaw = $this->decodeBase64Url($response['attestationObject'] ?? '');
        $attestationObject    = $this->cbor->decode($attestationObjectRaw);

        if (!is_array($attestationObject)) {
            throw new InvalidAttestationException('Invalid attestation object.');
        }

        $authDataRaw = $attestationObject['authData'] ?? null;
        $fmt         = $attestationObject['fmt'] ?? 'none';

        if (!is_string($authDataRaw)) {
            throw new InvalidAttestationException('Missing authenticator data.');
        }

        // 5. Parse authenticator data
        $authData = $this->parseAuthenticatorData($authDataRaw);

        // 6. Validate RP ID hash
        $expectedRpIdHash = hash('sha256', $this->_rp->id, true);
        if (!hash_equals($expectedRpIdHash, $authData['rpIdHash'])) {
            throw new InvalidAttestationException('RP ID hash mismatch.');
        }

        // 7. Verify flags
        if (!($authData['flags']['up'] ?? false)) {
            throw new InvalidAttestationException('User presence flag not set.');
        }

        // Enforce user verification when required
        $uvReq = $userVerificationRequirement ?? UserVerification::Preferred;
        if ($uvReq === UserVerification::Required && !($authData['flags']['uv'] ?? false)) {
            throw new InvalidAttestationException('User verification required but UV flag not set.');
        }

        if (!($authData['flags']['at'] ?? false)) {
            throw new InvalidAttestationException('Attested credential data flag not set.');
        }

        // 8. Extract credential
        $credentialId = $authData['credentialId'] ?? null;
        $publicKey    = $authData['publicKey'] ?? null;

        if ($credentialId === null || $publicKey === null) {
            throw new InvalidAttestationException('Missing credential data in authenticator data.');
        }

        // 9. Validate credential ID length (max 1023 bytes per spec §6.4.1.2)
        if (strlen($credentialId) > self::MAX_CREDENTIAL_ID_LENGTH) {
            throw new InvalidAttestationException(
                'Credential ID exceeds maximum allowed length of '
                . self::MAX_CREDENTIAL_ID_LENGTH . ' bytes.',
            );
        }

        // 10. Prevent duplicate credential registration
        if ($this->credentials->findById($credentialId) !== null) {
            throw new InvalidAttestationException('Credential ID is already registered.');
        }

        // 11. Determine algorithm
        $algorithm = CoseAlgorithm::tryFrom($publicKey[3] ?? 0) ?? CoseAlgorithm::ES256;

        // 12. Convert COSE key to PEM
        $pem = $this->coseKey->coseKeyToPem($publicKey, $algorithm);

        // 13. Verify attestation statement (if not 'none')
        if ($fmt !== 'none') {
            $this->verifyAttestationStatement(
                $fmt,
                $attestationObject['attStmt'] ?? [],
                $authDataRaw,
                $clientDataJson,
                $pem,
                $algorithm,
            );
        }

        // 14. Create and persist the credential
        $credentialSource = new PublicKeyCredentialSource(
            credentialId: $credentialId,
            publicKeyPem: $pem,
            algorithm: $algorithm,
            userHandle: $userHandle,
            signCount: $authData['signCount'] ?? 0,
            attestationType: $fmt,
            aaguid: bin2hex($authData['aaguid'] ?? ''),
            createdAt: time(),
            backupEligible: $authData['flags']['be'] ?? false,
            backupState: $authData['flags']['bs'] ?? false,
            uvInitialized: $authData['flags']['uv'] ?? false,
        );

        $this->credentials->save($credentialSource);

        return $credentialSource;
    }

    // ── Authentication Flow ────────────────────────────────────

    /**
     * Step 1: Generate authentication options for navigator.credentials.get().
     */
    public function generateAuthenticationOptions(
        ?string $userHandle = null,
        ?UserVerification $userVerification = null,
    ): RequestOptions {
        $challenge = random_bytes(32);

        $storageKey = $userHandle !== null ? "auth:{$userHandle}" : 'auth:anonymous';
        $this->challenges->store($storageKey, $challenge, $this->challengeTtl);

        // If user handle provided, allow their registered credentials
        $allowCredentials = [];
        if ($userHandle !== null) {
            $credentials = $this->credentials->findByUserHandle($userHandle);
            $allowCredentials = array_map(
                fn(PublicKeyCredentialSource $c) => $c->credentialId,
                $credentials,
            );
        }

        return new RequestOptions(
            challenge: $challenge,
            rpId: $this->_rp->id,
            timeout: $this->timeout,
            userVerification: $userVerification ?? UserVerification::Preferred,
            allowCredentials: $allowCredentials,
        );
    }

    /**
     * Step 2: Verify the authentication response.
     *
     * SECURITY:
     * - Challenge single-use
     * - RP ID hash validation
     * - User verification enforcement
     * - Signature verification against stored public key
     * - Sign count comparison to detect cloned authenticators
     *
     * @param array<string, string> $response Client response with:
     *   - clientDataJSON (base64url)
     *   - authenticatorData (base64url)
     *   - signature (base64url)
     *   - id (base64url credential ID)
     *   - userHandle (base64url, optional)
     *
     * @throws ChallengeExpiredException
     * @throws InvalidAssertionException
     */
    public function verifyAuthentication(
        array $response,
        ?string $userHandle = null,
        ?UserVerification $userVerificationRequirement = null,
    ): PublicKeyCredentialSource {
        // 1. Find the credential
        $credentialIdRaw = $this->decodeBase64Url($response['id'] ?? '');
        $credential      = $this->credentials->findById($credentialIdRaw);

        if ($credential === null) {
            throw new InvalidAssertionException('Credential not found.');
        }

        // Resolve user handle
        $resolvedUserHandle = $userHandle ?? $credential->userHandle;
        $storageKey = "auth:{$resolvedUserHandle}";

        // If anonymous flow, try the anonymous key
        if ($userHandle === null && $this->challenges->consume($storageKey) === null) {
            $storageKey = 'auth:anonymous';
        }

        // 2. Consume the challenge
        $expectedChallenge = $this->challenges->consume($storageKey);
        if ($expectedChallenge === null) {
            throw new ChallengeExpiredException('Authentication challenge not found or expired.');
        }

        // 3. Decode clientDataJSON
        $clientDataJson = $this->decodeBase64Url($response['clientDataJSON'] ?? '');
        $clientData     = json_decode($clientDataJson, true, 16, JSON_THROW_ON_ERROR);

        // 4. Validate client data
        if (($clientData['type'] ?? '') !== 'webauthn.get') {
            throw new InvalidAssertionException('Invalid client data type.');
        }

        $receivedChallenge = $this->decodeBase64Url($clientData['challenge'] ?? '');
        if (!hash_equals($expectedChallenge, $receivedChallenge)) {
            throw new InvalidAssertionException('Challenge mismatch.');
        }

        if (!$this->isOriginAllowed($clientData['origin'] ?? '')) {
            throw new InvalidAssertionException('Origin mismatch.');
        }

        // 5. Parse authenticator data
        $authDataRaw = $this->decodeBase64Url($response['authenticatorData'] ?? '');
        $authData    = $this->parseAuthenticatorData($authDataRaw);

        // 6. Validate RP ID hash
        $expectedRpIdHash = hash('sha256', $this->_rp->id, true);
        if (!hash_equals($expectedRpIdHash, $authData['rpIdHash'])) {
            throw new InvalidAssertionException('RP ID hash mismatch.');
        }

        // 7. Verify user presence
        if (!($authData['flags']['up'] ?? false)) {
            throw new InvalidAssertionException('User presence flag not set.');
        }

        // 8. Enforce user verification when required
        $uvReq = $userVerificationRequirement ?? UserVerification::Preferred;
        if ($uvReq === UserVerification::Required && !($authData['flags']['uv'] ?? false)) {
            throw new InvalidAssertionException('User verification required but UV flag not set.');
        }

        // 9. Verify sign count (detect cloned authenticators)
        $newSignCount = $authData['signCount'] ?? 0;
        if ($newSignCount > 0 && $newSignCount <= $credential->signCount) {
            throw new InvalidAssertionException(
                'Sign count regression detected — possible authenticator clone.',
            );
        }

        // 10. Verify signature
        //     Data = authenticatorData || SHA-256(clientDataJSON)
        $clientDataHash = hash('sha256', $clientDataJson, true);
        $signedData     = $authDataRaw . $clientDataHash;
        $signature      = $this->decodeBase64Url($response['signature'] ?? '');

        $valid = $this->coseKey->verify(
            $credential->publicKeyPem,
            $signedData,
            $signature,
            $credential->algorithm,
        );

        if (!$valid) {
            throw new InvalidAssertionException('Signature verification failed.');
        }

        // 11. Update sign count
        $this->credentials->updateSignCount($credentialIdRaw, $newSignCount);
        $credential->signCount = $newSignCount;

        return $credential;
    }

    // ── Credential Management ──────────────────────────────────

    /**
     * Get all credentials for a user.
     *
     * @return list<PublicKeyCredentialSource>
     */
    public function getCredentials(string $userHandle): array
    {
        return $this->credentials->findByUserHandle($userHandle);
    }

    /**
     * Delete a credential.
     */
    public function deleteCredential(string $credentialId): void
    {
        $this->credentials->delete($credentialId);
    }

    // ── Authenticator Data Parser ──────────────────────────────

    /**
     * Parse authenticator data binary format.
     *
     * @see https://www.w3.org/TR/webauthn-3/#sctn-authenticator-data
     *
     * @return array<string, mixed>
     */
    private function parseAuthenticatorData(string $authData): array
    {
        if (strlen($authData) < 37) {
            throw new InvalidAttestationException(
                'Authenticator data too short — minimum 37 bytes.',
            );
        }

        $rpIdHash  = substr($authData, 0, 32);
        $flags     = ord($authData[32]);
        $signCount = unpack('N', substr($authData, 33, 4))[1];

        $result = [
            'rpIdHash'  => $rpIdHash,
            'flags'     => [
                'up' => (bool) ($flags & 0x01),  // User Present
                'uv' => (bool) ($flags & 0x04),  // User Verified
                'be' => (bool) ($flags & 0x08),  // Backup Eligible
                'bs' => (bool) ($flags & 0x10),  // Backup State
                'at' => (bool) ($flags & 0x40),  // Attested credential data
                'ed' => (bool) ($flags & 0x80),  // Extension data
            ],
            'signCount' => $signCount,
        ];

        $offset = 37;

        // Parse attested credential data if present
        if ($result['flags']['at'] && strlen($authData) > $offset) {
            $aaguid       = substr($authData, $offset, 16);
            $credIdLength = unpack('n', substr($authData, $offset + 16, 2))[1];
            $credentialId = substr($authData, $offset + 18, $credIdLength);

            $offset += 18 + $credIdLength;

            // The rest is the CBOR-encoded COSE public key
            $publicKeyBytes = substr($authData, $offset);
            $publicKey      = $this->cbor->decode($publicKeyBytes);

            $result['aaguid']       = $aaguid;
            $result['credentialId'] = $credentialId;
            $result['publicKey']    = $publicKey;
        }

        return $result;
    }

    // ── Attestation Verification ───────────────────────────────

    /**
     * Verify an attestation statement.
     *
     * @param string              $fmt            Attestation format.
     * @param array<mixed>        $attStmt        Attestation statement.
     * @param string              $authDataRaw    Raw authenticator data.
     * @param string              $clientDataJson Raw client data JSON.
     * @param string              $publicKeyPem   Extracted public key PEM.
     * @param CoseAlgorithm       $algorithm      Algorithm used.
     *
     * @throws InvalidAttestationException
     */
    private function verifyAttestationStatement(
        string $fmt,
        array $attStmt,
        string $authDataRaw,
        string $clientDataJson,
        string $publicKeyPem,
        CoseAlgorithm $algorithm,
    ): void {
        match ($fmt) {
            'packed' => $this->verifyPackedAttestation(
                $attStmt, $authDataRaw, $clientDataJson, $publicKeyPem, $algorithm,
            ),
            'fido-u2f' => $this->verifyFidoU2fAttestation(
                $attStmt, $authDataRaw, $clientDataJson,
            ),
            'none' => null,
            default => throw new InvalidAttestationException(
                "Unsupported attestation format: {$fmt}.",
            ),
        };
    }

    /**
     * Verify 'packed' attestation (self-attestation).
     */
    private function verifyPackedAttestation(
        array $attStmt,
        string $authDataRaw,
        string $clientDataJson,
        string $publicKeyPem,
        CoseAlgorithm $algorithm,
    ): void {
        $sig = $attStmt['sig'] ?? null;
        if (!is_string($sig)) {
            throw new InvalidAttestationException('Missing signature in packed attestation.');
        }

        // Self-attestation: verify with the credential public key
        $clientDataHash = hash('sha256', $clientDataJson, true);
        $signedData     = $authDataRaw . $clientDataHash;

        if (!$this->coseKey->verify($publicKeyPem, $signedData, $sig, $algorithm)) {
            throw new InvalidAttestationException('Packed attestation signature invalid.');
        }
    }

    /**
     * Verify 'fido-u2f' attestation.
     *
     * SECURITY: Verifies the attestation signature against the x5c certificate
     * per the FIDO U2F attestation statement format spec.
     */
    private function verifyFidoU2fAttestation(
        array $attStmt,
        string $authDataRaw,
        string $clientDataJson,
    ): void {
        $sig = $attStmt['sig'] ?? null;
        $x5c = $attStmt['x5c'] ?? null;

        if (!is_string($sig) || !is_array($x5c) || !isset($x5c[0]) || !is_string($x5c[0])) {
            throw new InvalidAttestationException('Invalid FIDO U2F attestation statement.');
        }

        // Build the PEM certificate from raw DER bytes
        $certPem = "-----BEGIN CERTIFICATE-----\n"
            . chunk_split(base64_encode($x5c[0]), 64, "\n")
            . "-----END CERTIFICATE-----\n";

        $certKey = openssl_pkey_get_public($certPem);
        if ($certKey === false) {
            throw new InvalidAttestationException('Invalid attestation certificate in FIDO U2F.');
        }

        // Parse credential public key to extract EC coordinates
        $authData     = $this->parseAuthenticatorData($authDataRaw);
        $rpIdHash     = substr($authDataRaw, 0, 32);
        $clientDataHash = hash('sha256', $clientDataJson, true);
        $credentialId = $authData['credentialId'] ?? '';
        $publicKey    = $authData['publicKey'] ?? [];

        $x = $publicKey[-2] ?? '';
        $y = $publicKey[-3] ?? '';

        if (!is_string($x) || !is_string($y)) {
            throw new InvalidAttestationException('Invalid public key in FIDO U2F attestation.');
        }

        // Validate EC coordinate lengths (P-256 = exactly 32 bytes after any leading-zero padding;
        // reject zero-length or oversized coordinates as malformed)
        if (strlen($x) === 0 || strlen($x) > 32 || strlen($y) === 0 || strlen($y) > 32) {
            throw new InvalidAttestationException(
                'EC coordinate must be between 1 and 32 bytes for P-256.',
            );
        }

        // Verification data: 0x00 || rpIdHash || clientDataHash || credentialId || publicKeyU2F
        $publicKeyU2F     = "\x04"
            . str_pad($x, 32, "\0", STR_PAD_LEFT)
            . str_pad($y, 32, "\0", STR_PAD_LEFT);
        $verificationData = "\x00" . $rpIdHash . $clientDataHash . $credentialId . $publicKeyU2F;

        $result = openssl_verify($verificationData, $sig, $certKey, OPENSSL_ALGO_SHA256);
        if ($result !== 1) {
            throw new InvalidAttestationException('FIDO U2F attestation signature invalid.');
        }
    }

    // ── Helpers ─────────────────────────────────────────────────

    /**
     * Decode base64url (URL-safe base64 without padding).
     */
    private function decodeBase64Url(string $data): string
    {
        $data      = strtr($data, '-_', '+/');
        $remainder = strlen($data) % 4;
        if ($remainder !== 0) {
            $data .= str_repeat('=', 4 - $remainder);
        }

        $decoded = base64_decode($data, true);
        if ($decoded === false) {
            throw new InvalidAttestationException('Invalid base64url encoding.');
        }

        return $decoded;
    }

    /**
     * Check whether an origin is allowed.
     *
     * SECURITY: Uses hash_equals() for timing-safe comparison to prevent
     * timing side-channels on the primary RP origin.
     */
    private function isOriginAllowed(string $origin): bool
    {
        if (hash_equals($this->expectedOrigin, $origin)) {
            return true;
        }

        foreach ($this->allowedOrigins as $allowed) {
            if (hash_equals($allowed, $origin)) {
                return true;
            }
        }

        return false;
    }
}
