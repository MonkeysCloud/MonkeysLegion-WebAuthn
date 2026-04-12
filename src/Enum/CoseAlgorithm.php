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
 * Public key credential algorithm identifiers (COSE).
 *
 * @see https://www.iana.org/assignments/cose/cose.xhtml#algorithms
 */
enum CoseAlgorithm: int
{
    case ES256  = -7;    // ECDSA w/ SHA-256 (P-256)
    case ES384  = -35;   // ECDSA w/ SHA-384 (P-384)
    case ES512  = -36;   // ECDSA w/ SHA-512 (P-521)
    case RS256  = -257;  // RSASSA-PKCS1-v1_5 w/ SHA-256
    case RS384  = -258;  // RSASSA-PKCS1-v1_5 w/ SHA-384
    case RS512  = -259;  // RSASSA-PKCS1-v1_5 w/ SHA-512
    case PS256  = -37;   // RSASSA-PSS w/ SHA-256
    case EdDSA  = -8;    // EdDSA (Ed25519)

    /**
     * OpenSSL algorithm constant for signature verification.
     */
    public function opensslAlgorithm(): int
    {
        return match ($this) {
            self::ES256, self::RS256, self::PS256 => OPENSSL_ALGO_SHA256,
            self::ES384, self::RS384              => OPENSSL_ALGO_SHA384,
            self::ES512, self::RS512              => OPENSSL_ALGO_SHA512,
            self::EdDSA                           => 0, // Handled separately
        };
    }

    /**
     * Whether this is an EC (elliptic curve) algorithm.
     */
    public function isEllipticCurve(): bool
    {
        return match ($this) {
            self::ES256, self::ES384, self::ES512, self::EdDSA => true,
            default => false,
        };
    }

    /**
     * Get the expected EC key size in bytes.
     */
    public function ecKeySize(): int
    {
        return match ($this) {
            self::ES256  => 32,
            self::ES384  => 48,
            self::ES512  => 66,
            self::EdDSA  => 32,
            default      => 0,
        };
    }
}
