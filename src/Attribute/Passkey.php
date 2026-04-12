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

namespace MonkeysLegion\WebAuthn\Attribute;

use Attribute;

/**
 * Mark a route or controller as requiring passkey/WebAuthn authentication.
 *
 * Usage:
 *   #[Passkey]                               — default settings
 *   #[Passkey(userVerification: 'required')]  — biometric required
 */
#[Attribute(Attribute::TARGET_CLASS | Attribute::TARGET_METHOD)]
final readonly class Passkey
{
    public function __construct(
        public string $userVerification = 'preferred',
    ) {}
}
