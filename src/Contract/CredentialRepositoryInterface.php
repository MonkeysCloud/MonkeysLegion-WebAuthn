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

namespace MonkeysLegion\WebAuthn\Contract;

use MonkeysLegion\WebAuthn\DTO\PublicKeyCredentialSource;

/**
 * Contract for credential persistence.
 */
interface CredentialRepositoryInterface
{
    public function findById(string $credentialId): ?PublicKeyCredentialSource;

    /** @return list<PublicKeyCredentialSource> */
    public function findByUserHandle(string $userHandle): array;

    public function save(PublicKeyCredentialSource $source): void;

    public function updateSignCount(string $credentialId, int $signCount): void;

    public function delete(string $credentialId): void;
}
