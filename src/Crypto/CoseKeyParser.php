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

namespace MonkeysLegion\WebAuthn\Crypto;

use MonkeysLegion\WebAuthn\Enum\CoseAlgorithm;
use MonkeysLegion\WebAuthn\Exception\WebAuthnException;

/**
 * COSE key → PEM converter and signature verifier.
 *
 * SECURITY: Validates key structure before conversion. Rejects
 * malformed keys rather than guessing — fail closed.
 */
final class CoseKeyParser
{
    /**
     * Convert a COSE key map (from CBOR) to PEM format.
     *
     * @param array<int|string, mixed> $coseKey CBOR-decoded COSE key map.
     *
     * @throws WebAuthnException On unsupported or malformed key.
     */
    public function coseKeyToPem(array $coseKey, CoseAlgorithm $algorithm): string
    {
        // Key type: 1 = OKP, 2 = EC2, 3 = RSA
        $keyType = $coseKey[1] ?? null;

        return match ($keyType) {
            1       => $this->okpKeyToPem($coseKey, $algorithm),
            2       => $this->ec2KeyToPem($coseKey, $algorithm),
            3       => $this->rsaKeyToPem($coseKey),
            default => throw new WebAuthnException("Unsupported COSE key type: {$keyType}."),
        };
    }

    /**
     * Verify a signature using a PEM public key.
     *
     * SECURITY: Uses OpenSSL for signature verification.
     * EC signatures are converted from raw (r||s) to DER format.
     */
    public function verify(
        string $publicKeyPem,
        string $data,
        string $signature,
        CoseAlgorithm $algorithm,
    ): bool {
        $key = openssl_pkey_get_public($publicKeyPem);
        if ($key === false) {
            return false;
        }

        // EC signatures from WebAuthn are raw (r||s), need DER conversion
        if ($algorithm->isEllipticCurve()) {
            $signature = $this->rawEcToDer($signature, $algorithm->ecKeySize());
        }

        $result = openssl_verify($data, $signature, $key, $algorithm->opensslAlgorithm());

        return $result === 1;
    }

    // ── EC2 Key (P-256, P-384, P-521) ──────────────────────────

    private function ec2KeyToPem(array $coseKey, CoseAlgorithm $algorithm): string
    {
        // -1 = crv, -2 = x coordinate, -3 = y coordinate
        $x = $coseKey[-2] ?? null;
        $y = $coseKey[-3] ?? null;

        if (!is_string($x) || !is_string($y)) {
            throw new WebAuthnException('Invalid EC2 COSE key: missing x/y coordinates.');
        }

        $keySize = $algorithm->ecKeySize();

        // Pad to correct size
        $x = str_pad($x, $keySize, "\0", STR_PAD_LEFT);
        $y = str_pad($y, $keySize, "\0", STR_PAD_LEFT);

        // Uncompressed point: 0x04 || x || y
        $uncompressedPoint = "\x04" . $x . $y;

        // OID for the curve
        $curveOid = match ($algorithm) {
            CoseAlgorithm::ES256 => "\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07", // P-256
            CoseAlgorithm::ES384 => "\x06\x05\x2b\x81\x04\x00\x22",             // P-384
            CoseAlgorithm::ES512 => "\x06\x05\x2b\x81\x04\x00\x23",             // P-521
            default => throw new WebAuthnException("Unsupported EC algorithm: {$algorithm->name}."),
        };

        // Build SubjectPublicKeyInfo DER
        $algorithmIdentifier = $this->asn1Sequence(
            "\x06\x07\x2a\x86\x48\xce\x3d\x02\x01" . // OID: EC public key
            $curveOid
        );

        $subjectPublicKey = "\x03" . $this->asn1Length(strlen($uncompressedPoint) + 1)
            . "\x00" . $uncompressedPoint;

        $spki = $this->asn1Sequence($algorithmIdentifier . $subjectPublicKey);

        return "-----BEGIN PUBLIC KEY-----\n"
            . chunk_split(base64_encode($spki), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
    }

    // ── RSA Key ────────────────────────────────────────────────

    private function rsaKeyToPem(array $coseKey): string
    {
        // -1 = n (modulus), -2 = e (exponent)
        $n = $coseKey[-1] ?? null;
        $e = $coseKey[-2] ?? null;

        if (!is_string($n) || !is_string($e)) {
            throw new WebAuthnException('Invalid RSA COSE key: missing n/e.');
        }

        $modulus  = $this->asn1UnsignedInteger($n);
        $exponent = $this->asn1UnsignedInteger($e);

        $rsaPublicKey = $this->asn1Sequence($modulus . $exponent);

        $algorithmIdentifier = $this->asn1Sequence(
            "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01" . // OID: rsaEncryption
            "\x05\x00" // NULL
        );

        $subjectPublicKey = "\x03" . $this->asn1Length(strlen($rsaPublicKey) + 1)
            . "\x00" . $rsaPublicKey;

        $spki = $this->asn1Sequence($algorithmIdentifier . $subjectPublicKey);

        return "-----BEGIN PUBLIC KEY-----\n"
            . chunk_split(base64_encode($spki), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
    }

    // ── OKP Key (Ed25519) ──────────────────────────────────────

    private function okpKeyToPem(array $coseKey, CoseAlgorithm $algorithm): string
    {
        if ($algorithm !== CoseAlgorithm::EdDSA) {
            throw new WebAuthnException(
                "OKP key type requires EdDSA algorithm, got: {$algorithm->name}.",
            );
        }

        // -2 = x (public key bytes)
        $x = $coseKey[-2] ?? null;
        if (!is_string($x)) {
            throw new WebAuthnException('Invalid OKP COSE key: missing x coordinate.');
        }

        // Ed25519 public key is exactly 32 bytes
        if (strlen($x) !== 32) {
            throw new WebAuthnException('Invalid Ed25519 key: expected 32 bytes.');
        }

        // Build SubjectPublicKeyInfo DER for Ed25519
        // AlgorithmIdentifier OID: 1.3.101.112 = 06 03 2b 65 70
        $algorithmIdentifier = $this->asn1Sequence("\x06\x03\x2b\x65\x70");

        $subjectPublicKey = "\x03" . $this->asn1Length(strlen($x) + 1) . "\x00" . $x;

        $spki = $this->asn1Sequence($algorithmIdentifier . $subjectPublicKey);

        return "-----BEGIN PUBLIC KEY-----\n"
            . chunk_split(base64_encode($spki), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
    }

    // ── EC Signature Conversion ────────────────────────────────

    /**
     * Convert raw EC signature (r || s) to DER format.
     */
    private function rawEcToDer(string $signature, int $keySize): string
    {
        if (strlen($signature) !== $keySize * 2) {
            // Already DER or malformed — return as-is, let OpenSSL reject
            return $signature;
        }

        $r = substr($signature, 0, $keySize);
        $s = substr($signature, $keySize);

        $r = ltrim($r, "\x00");
        $s = ltrim($s, "\x00");

        // Ensure positive integer encoding
        if (ord($r[0]) > 0x7f) {
            $r = "\x00" . $r;
        }
        if (ord($s[0]) > 0x7f) {
            $s = "\x00" . $s;
        }

        $rDer = "\x02" . $this->asn1Length(strlen($r)) . $r;
        $sDer = "\x02" . $this->asn1Length(strlen($s)) . $s;

        // Use asn1Length() rather than chr() because chr() only encodes 0–255 and does not
        // produce the DER long-form (0x81/0x82 prefix) required for lengths >= 128.
        return "\x30" . $this->asn1Length(strlen($rDer) + strlen($sDer)) . $rDer . $sDer;
    }

    // ── ASN.1 DER Helpers ──────────────────────────────────────

    private function asn1Sequence(string $contents): string
    {
        return "\x30" . $this->asn1Length(strlen($contents)) . $contents;
    }

    private function asn1UnsignedInteger(string $data): string
    {
        // Remove leading zeros but keep at least one byte
        $data = ltrim($data, "\x00") ?: "\x00";

        // Add padding byte if high bit set (to keep positive)
        if (ord($data[0]) > 0x7f) {
            $data = "\x00" . $data;
        }

        return "\x02" . $this->asn1Length(strlen($data)) . $data;
    }

    private function asn1Length(int $length): string
    {
        if ($length < 0x80) {
            return chr($length);
        }

        $bytes = '';
        $temp  = $length;
        while ($temp > 0) {
            $bytes = chr($temp & 0xff) . $bytes;
            $temp >>= 8;
        }

        return chr(0x80 | strlen($bytes)) . $bytes;
    }
}
