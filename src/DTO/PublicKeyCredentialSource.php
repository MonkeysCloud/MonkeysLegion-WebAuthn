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

namespace MonkeysLegion\WebAuthn\DTO;

use MonkeysLegion\WebAuthn\Enum\CoseAlgorithm;

/**
 * Stored credential — persisted after successful registration.
 *
 * SECURITY: The public key PEM and credential ID are sensitive data —
 * never expose the raw credential source to client-side code.
 */
final class PublicKeyCredentialSource
{
    public function __construct(
        public readonly string $credentialId,
        public readonly string $publicKeyPem,
        public readonly CoseAlgorithm $algorithm,
        public readonly string $userHandle,
        public int $signCount = 0,
        public readonly ?string $attestationType = null,
        public readonly ?string $aaguid = null,
        public readonly int $createdAt = 0,
        public readonly bool $backupEligible = false,
        public readonly bool $backupState = false,
        public readonly bool $uvInitialized = false,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'credential_id'    => base64_encode($this->credentialId),
            'public_key_pem'   => $this->publicKeyPem,
            'algorithm'        => $this->algorithm->value,
            'user_handle'      => $this->userHandle,
            'sign_count'       => $this->signCount,
            'attestation_type' => $this->attestationType,
            'aaguid'           => $this->aaguid,
            'created_at'       => $this->createdAt,
            'backup_eligible'  => $this->backupEligible,
            'backup_state'     => $this->backupState,
            'uv_initialized'   => $this->uvInitialized,
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            credentialId: base64_decode($data['credential_id']),
            publicKeyPem: $data['public_key_pem'],
            algorithm: CoseAlgorithm::from($data['algorithm']),
            userHandle: $data['user_handle'],
            signCount: $data['sign_count'] ?? 0,
            attestationType: $data['attestation_type'] ?? null,
            aaguid: $data['aaguid'] ?? null,
            createdAt: $data['created_at'] ?? 0,
            backupEligible: $data['backup_eligible'] ?? false,
            backupState: $data['backup_state'] ?? false,
            uvInitialized: $data['uv_initialized'] ?? false,
        );
    }
}
