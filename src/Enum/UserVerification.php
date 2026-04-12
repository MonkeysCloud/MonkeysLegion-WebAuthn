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
 * User verification requirement.
 */
enum UserVerification: string
{
    case Required    = 'required';
    case Preferred   = 'preferred';
    case Discouraged = 'discouraged';
}
