<?php

declare(strict_types=1);

namespace MonkeysLegion\WebAuthn\Contract;

use MonkeysLegion\WebAuthn\Enum\ChallengeCeremony;

interface ScopedChallengeStorageInterface extends ScopedStorageInterface
{
    /**
     * Store a fresh 32-byte challenge. The context comes from the server-side
     * session, and the owner is null only for discoverable authentication.
     * Inserting the same scoped challenge must not extend its lifetime.
     */
    public function store(string $context, ChallengeCeremony $ceremony, ?string $userHandle, string $challenge, int $ttl = 300): void;

    /**
     * Atomically and durably consume exactly one matching, live challenge.
     * A mismatch must not consume another challenge. Storage errors throw.
     */
    public function consume(string $context, ChallengeCeremony $ceremony, ?string $userHandle, string $challenge): bool;
}
