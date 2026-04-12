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

use MonkeysLegion\WebAuthn\Exception\CborException;

/**
 * Lightweight CBOR decoder — enough for WebAuthn attestation objects.
 *
 * SECURITY: Only decodes the CBOR structures used in WebAuthn
 * (maps, byte strings, text strings, integers, arrays, booleans).
 * Does NOT decode arbitrary CBOR — intentionally limited attack surface.
 *
 * @see https://tools.ietf.org/html/rfc7049
 */
final class CborDecoder
{
    private string $data;
    private int $offset;
    private int $dataLength;

    /**
     * Decode a CBOR byte string into a PHP value.
     *
     * @throws CborException On malformed CBOR data.
     */
    public function decode(string $data): mixed
    {
        $this->data       = $data;
        $this->offset     = 0;
        $this->dataLength = strlen($data);

        return $this->decodeItem();
    }

    private function decodeItem(): mixed
    {
        if ($this->offset >= $this->dataLength) {
            throw new CborException('Unexpected end of CBOR data.');
        }

        $initialByte = ord($this->data[$this->offset]);
        $majorType   = $initialByte >> 5;
        $additional  = $initialByte & 0x1f;
        $this->offset++;

        return match ($majorType) {
            0 => $this->decodeUnsignedInteger($additional),       // Unsigned integer
            1 => -1 - $this->decodeUnsignedInteger($additional),  // Negative integer
            2 => $this->decodeByteString($additional),            // Byte string
            3 => $this->decodeTextString($additional),            // Text string
            4 => $this->decodeArray($additional),                 // Array
            5 => $this->decodeMap($additional),                   // Map
            6 => $this->decodeTag($additional),                   // Tag
            7 => $this->decodeSimple($additional),                // Simple/float
            default => throw new CborException("Unknown CBOR major type: {$majorType}."),
        };
    }

    private function decodeUnsignedInteger(int $additional): int
    {
        return match (true) {
            $additional < 24  => $additional,
            $additional === 24 => $this->readUint8(),
            $additional === 25 => $this->readUint16(),
            $additional === 26 => $this->readUint32(),
            $additional === 27 => $this->readUint64(),
            default => throw new CborException("Invalid additional info for integer: {$additional}."),
        };
    }

    private function decodeByteString(int $additional): string
    {
        $length = $this->decodeUnsignedInteger($additional);
        return $this->readBytes($length);
    }

    private function decodeTextString(int $additional): string
    {
        $length = $this->decodeUnsignedInteger($additional);
        return $this->readBytes($length);
    }

    /**
     * @return list<mixed>
     */
    private function decodeArray(int $additional): array
    {
        $count = $this->decodeUnsignedInteger($additional);
        $items = [];

        for ($i = 0; $i < $count; $i++) {
            $items[] = $this->decodeItem();
        }

        return $items;
    }

    /**
     * @return array<int|string, mixed>
     */
    private function decodeMap(int $additional): array
    {
        $count = $this->decodeUnsignedInteger($additional);
        $map   = [];

        for ($i = 0; $i < $count; $i++) {
            $key        = $this->decodeItem();
            $value      = $this->decodeItem();
            $map[$key]  = $value;
        }

        return $map;
    }

    private function decodeTag(int $additional): mixed
    {
        // Read and discard the tag number, just return the value
        $this->decodeUnsignedInteger($additional);
        return $this->decodeItem();
    }

    private function decodeSimple(int $additional): mixed
    {
        return match ($additional) {
            20 => false,  // False
            21 => true,   // True
            22 => null,   // Null
            25 => $this->readFloat16(),
            26 => $this->readFloat32(),
            27 => $this->readFloat64(),
            default => throw new CborException("Unsupported CBOR simple value: {$additional}."),
        };
    }

    // ── Binary Reader Helpers ──────────────────────────────────

    private function readBytes(int $length): string
    {
        if ($this->offset + $length > $this->dataLength) {
            throw new CborException('Unexpected end of CBOR data while reading bytes.');
        }

        $bytes = substr($this->data, $this->offset, $length);
        $this->offset += $length;

        return $bytes;
    }

    private function readUint8(): int
    {
        $bytes = $this->readBytes(1);
        return ord($bytes);
    }

    private function readUint16(): int
    {
        $bytes = $this->readBytes(2);
        return unpack('n', $bytes)[1];
    }

    private function readUint32(): int
    {
        $bytes = $this->readBytes(4);
        return unpack('N', $bytes)[1];
    }

    private function readUint64(): int
    {
        $bytes = $this->readBytes(8);
        $result = unpack('J', $bytes)[1];

        if ($result < 0) {
            throw new CborException('CBOR integer overflow — value exceeds PHP_INT_MAX.');
        }

        return $result;
    }

    private function readFloat16(): float
    {
        $bytes = $this->readBytes(2);
        $half  = unpack('n', $bytes)[1];

        $sign     = ($half >> 15) & 0x1;
        $exponent = ($half >> 10) & 0x1f;
        $mantissa = $half & 0x3ff;

        if ($exponent === 0) {
            $value = $mantissa * (2 ** -24);
        } elseif ($exponent === 31) {
            $value = $mantissa === 0 ? INF : NAN;
        } else {
            $value = ($mantissa + 1024) * (2 ** ($exponent - 25));
        }

        return $sign ? -$value : $value;
    }

    private function readFloat32(): float
    {
        $bytes = $this->readBytes(4);
        return unpack('G', $bytes)[1];
    }

    private function readFloat64(): float
    {
        $bytes = $this->readBytes(8);
        return unpack('E', $bytes)[1];
    }
}
