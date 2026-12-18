<?php

declare(strict_types=1);

namespace MonkeysLegion\WebAuthn\Contract;

use MonkeysLegion\WebAuthn\DTO\PublicKeyCredentialSource;
use MonkeysLegion\WebAuthn\DTO\StoredCredential;
use MonkeysLegion\WebAuthn\Exception\DuplicateCredentialException;

/** A repository instance serves exactly one trusted tenant and relying party. */
interface ScopedCredentialRepositoryInterface
{
    public function findById(string $credentialId): ?StoredCredential;

    /** @return list<StoredCredential> */
    public function findByUserHandle(string $userHandle): array;

    /** @throws DuplicateCredentialException If the ID already exists in this scope. */
    public function register(PublicKeyCredentialSource $source): void;

    /**
     * Advance from an observed revision in one atomic write, including 0 -> 0
     * for authenticators without counters. Every successful write rotates the
     * revision. Return false for a stale revision, missing row or non-advancing
     * counter; invalid inputs and storage failures throw.
     */
    public function compareAndSwapSignCount(string $credentialId, string $expectedRevision, int $newSignCount): bool;

    public function deleteForUser(string $credentialId, string $userHandle): bool;
}
