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
 * Authenticator attachment modality.
 */
enum AuthenticatorAttachment: string
{
    case Platform      = 'platform';
    case CrossPlatform = 'cross-platform';
}
