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

/**
 * Contract for challenge storage — session-based or cache-based.
 *
 * SECURITY: Challenges must be single-use and time-limited.
 */
interface ChallengeStorageInterface
{
    /**
     * Store a challenge for later verification.
     *
     * @param int $ttl Time to live in seconds.
     */
    public function store(string $key, string $challenge, int $ttl = 300): void;

    /**
     * Retrieve and consume a challenge (single-use).
     */
    public function consume(string $key): ?string;
}
