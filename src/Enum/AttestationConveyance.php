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

namespace MonkeysLegion\WebAuthn\Enum;

/**
 * Attestation conveyance preference.
 *
 * @see https://www.w3.org/TR/webauthn-3/#enum-attestation-convey
 */
enum AttestationConveyance: string
{
    case None       = 'none';
    case Indirect   = 'indirect';
    case Direct     = 'direct';
    case Enterprise = 'enterprise';
}
