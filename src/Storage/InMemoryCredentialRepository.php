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

namespace MonkeysLegion\WebAuthn\Storage;

use MonkeysLegion\WebAuthn\Contract\CredentialRepositoryInterface;
use MonkeysLegion\WebAuthn\DTO\PublicKeyCredentialSource;

/**
 * In-memory credential storage — for testing.
 */
final class InMemoryCredentialRepository implements CredentialRepositoryInterface
{
    /** @var array<string, PublicKeyCredentialSource> */
    private array $credentials = [];

    public function findById(string $credentialId): ?PublicKeyCredentialSource
    {
        return $this->credentials[base64_encode($credentialId)] ?? null;
    }

    public function findByUserHandle(string $userHandle): array
    {
        return array_values(
            array_filter(
                $this->credentials,
                fn(PublicKeyCredentialSource $c) => $c->userHandle === $userHandle,
            ),
        );
    }

    public function save(PublicKeyCredentialSource $source): void
    {
        $this->credentials[base64_encode($source->credentialId)] = $source;
    }

    public function updateSignCount(string $credentialId, int $signCount): void
    {
        $key = base64_encode($credentialId);
        if (isset($this->credentials[$key])) {
            $this->credentials[$key]->signCount = $signCount;
        }
    }

    public function delete(string $credentialId): void
    {
        unset($this->credentials[base64_encode($credentialId)]);
    }
}
