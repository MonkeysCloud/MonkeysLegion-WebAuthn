<?php

declare(strict_types=1);

namespace MonkeysLegion\WebAuthn\Tests;

use MonkeysLegion\WebAuthn\Attribute\Passkey;
use MonkeysLegion\WebAuthn\Contract\ChallengeStorageInterface;
use MonkeysLegion\WebAuthn\Contract\CredentialRepositoryInterface;
use MonkeysLegion\WebAuthn\Crypto\CborDecoder;
use MonkeysLegion\WebAuthn\Crypto\CoseKeyParser;
use MonkeysLegion\WebAuthn\DTO\CreationOptions;
use MonkeysLegion\WebAuthn\DTO\PublicKeyCredentialSource;
use MonkeysLegion\WebAuthn\DTO\RelyingParty;
use MonkeysLegion\WebAuthn\DTO\RequestOptions;
use MonkeysLegion\WebAuthn\DTO\UserEntity;
use MonkeysLegion\WebAuthn\Enum\AttestationConveyance;
use MonkeysLegion\WebAuthn\Enum\AuthenticatorAttachment;
use MonkeysLegion\WebAuthn\Enum\CoseAlgorithm;
use MonkeysLegion\WebAuthn\Enum\ResidentKey;
use MonkeysLegion\WebAuthn\Enum\UserVerification;
use MonkeysLegion\WebAuthn\Exception\CborException;
use MonkeysLegion\WebAuthn\Exception\ChallengeExpiredException;
use MonkeysLegion\WebAuthn\Exception\InvalidAssertionException;
use MonkeysLegion\WebAuthn\Exception\InvalidAttestationException;
use MonkeysLegion\WebAuthn\Exception\WebAuthnException;
use MonkeysLegion\WebAuthn\Service\WebAuthnService;
use MonkeysLegion\WebAuthn\Storage\InMemoryChallengeStorage;
use MonkeysLegion\WebAuthn\Storage\InMemoryCredentialRepository;
use PHPUnit\Framework\TestCase;

final class WebAuthnTest extends TestCase
{
    private string $rpId   = 'example.com';
    private string $rpName = 'Example App';

    // ── Enums ───────────────────────────────────────────────

    public function test_cose_algorithm_values(): void
    {
        $this->assertSame(-7, CoseAlgorithm::ES256->value);
        $this->assertSame(-257, CoseAlgorithm::RS256->value);
        $this->assertSame(-8, CoseAlgorithm::EdDSA->value);
    }

    public function test_cose_algorithm_is_ec(): void
    {
        $this->assertTrue(CoseAlgorithm::ES256->isEllipticCurve());
        $this->assertTrue(CoseAlgorithm::ES384->isEllipticCurve());
        $this->assertFalse(CoseAlgorithm::RS256->isEllipticCurve());
    }

    public function test_cose_algorithm_ec_key_size(): void
    {
        $this->assertSame(32, CoseAlgorithm::ES256->ecKeySize());
        $this->assertSame(48, CoseAlgorithm::ES384->ecKeySize());
        $this->assertSame(0, CoseAlgorithm::RS256->ecKeySize());
    }

    public function test_cose_algorithm_openssl(): void
    {
        $this->assertSame(OPENSSL_ALGO_SHA256, CoseAlgorithm::ES256->opensslAlgorithm());
        $this->assertSame(OPENSSL_ALGO_SHA384, CoseAlgorithm::ES384->opensslAlgorithm());
    }

    public function test_attestation_conveyance(): void
    {
        $this->assertSame('none', AttestationConveyance::None->value);
        $this->assertSame('direct', AttestationConveyance::Direct->value);
        $this->assertSame('enterprise', AttestationConveyance::Enterprise->value);
    }

    public function test_authenticator_attachment(): void
    {
        $this->assertSame('platform', AuthenticatorAttachment::Platform->value);
        $this->assertSame('cross-platform', AuthenticatorAttachment::CrossPlatform->value);
    }

    public function test_user_verification(): void
    {
        $this->assertSame('required', UserVerification::Required->value);
        $this->assertSame('preferred', UserVerification::Preferred->value);
        $this->assertSame('discouraged', UserVerification::Discouraged->value);
    }

    public function test_resident_key(): void
    {
        $this->assertSame('required', ResidentKey::Required->value);
        $this->assertSame('preferred', ResidentKey::Preferred->value);
    }

    // ── DTOs ────────────────────────────────────────────────

    public function test_relying_party(): void
    {
        $rp = new RelyingParty('example.com', 'Example', 'icon.png');
        $this->assertSame('example.com', $rp->id);
        $this->assertSame('Example', $rp->name);
        $arr = $rp->toArray();
        $this->assertSame('example.com', $arr['id']);
        $this->assertSame('icon.png', $arr['icon']);
    }

    public function test_relying_party_without_icon(): void
    {
        $rp  = new RelyingParty('example.com', 'Example');
        $arr = $rp->toArray();
        $this->assertArrayNotHasKey('icon', $arr);
    }

    public function test_user_entity(): void
    {
        $user = new UserEntity('user-1', 'john@example.com', 'John Doe');
        $this->assertSame('user-1', $user->id);
        $arr = $user->toArray();
        $this->assertSame('John Doe', $arr['displayName']);
    }

    public function test_credential_source(): void
    {
        $source = new PublicKeyCredentialSource(
            credentialId: 'cred-123',
            publicKeyPem: '-----BEGIN PUBLIC KEY-----...',
            algorithm: CoseAlgorithm::ES256,
            userHandle: 'user-1',
            signCount: 5,
            attestationType: 'none',
            aaguid: '0000',
            createdAt: 1000,
            backupEligible: true,
            backupState: false,
            uvInitialized: true,
        );

        $this->assertSame('cred-123', $source->credentialId);
        $this->assertSame(CoseAlgorithm::ES256, $source->algorithm);
        $this->assertSame(5, $source->signCount);
        $this->assertTrue($source->backupEligible);
        $this->assertFalse($source->backupState);
        $this->assertTrue($source->uvInitialized);

        $arr = $source->toArray();
        $this->assertSame(-7, $arr['algorithm']);
        $this->assertSame('user-1', $arr['user_handle']);
        $this->assertTrue($arr['backup_eligible']);
        $this->assertFalse($arr['backup_state']);
        $this->assertTrue($arr['uv_initialized']);
    }

    public function test_credential_source_from_array(): void
    {
        $data = [
            'credential_id'    => base64_encode('cred-1'),
            'public_key_pem'   => 'PEM',
            'algorithm'        => -7,
            'user_handle'      => 'user-1',
            'sign_count'       => 10,
            'attestation_type' => 'none',
            'aaguid'           => 'abc',
            'backup_eligible'  => true,
            'backup_state'     => true,
            'uv_initialized'   => true,
        ];

        $source = PublicKeyCredentialSource::fromArray($data);
        $this->assertSame('cred-1', $source->credentialId);
        $this->assertSame(CoseAlgorithm::ES256, $source->algorithm);
        $this->assertSame(10, $source->signCount);
        $this->assertTrue($source->backupEligible);
        $this->assertTrue($source->backupState);
        $this->assertTrue($source->uvInitialized);
    }

    public function test_credential_source_from_array_defaults_backup_fields(): void
    {
        $data = [
            'credential_id'  => base64_encode('cred-2'),
            'public_key_pem' => 'PEM',
            'algorithm'      => -7,
            'user_handle'    => 'user-1',
        ];

        $source = PublicKeyCredentialSource::fromArray($data);
        $this->assertFalse($source->backupEligible);
        $this->assertFalse($source->backupState);
        $this->assertFalse($source->uvInitialized);
        $this->assertSame(0, $source->signCount);
    }

    public function test_creation_options(): void
    {
        $rp   = new RelyingParty('example.com', 'Example');
        $user = new UserEntity('u1', 'a@b.com', 'Test');

        $opts = new CreationOptions(
            rp: $rp,
            user: $user,
            challenge: 'test-challenge',
            algorithms: [CoseAlgorithm::ES256],
            timeout: 30000,
            attestation: AttestationConveyance::Direct,
        );

        $arr = $opts->toArray();
        $this->assertSame('example.com', $arr['rp']['id']);
        $this->assertSame(base64_encode('test-challenge'), $arr['challenge']);
        $this->assertSame('direct', $arr['attestation']);
        $this->assertCount(1, $arr['pubKeyCredParams']);
        $this->assertSame(-7, $arr['pubKeyCredParams'][0]['alg']);
    }

    public function test_creation_options_exclude_credentials(): void
    {
        $rp   = new RelyingParty('example.com', 'Example');
        $user = new UserEntity('u1', 'a@b.com', 'Test');

        $opts = new CreationOptions(
            rp: $rp,
            user: $user,
            challenge: 'ch',
            excludeCredentials: ['cred-1', 'cred-2'],
        );

        $arr = $opts->toArray();
        $this->assertCount(2, $arr['excludeCredentials']);
    }

    public function test_request_options(): void
    {
        $opts = new RequestOptions(
            challenge: 'challenge-data',
            rpId: 'example.com',
            timeout: 45000,
            userVerification: UserVerification::Required,
            allowCredentials: ['cred-1'],
        );

        $arr = $opts->toArray();
        $this->assertSame('example.com', $arr['rpId']);
        $this->assertSame('required', $arr['userVerification']);
        $this->assertCount(1, $arr['allowCredentials']);
    }

    // ── Exceptions ──────────────────────────────────────────

    public function test_exception_hierarchy(): void
    {
        $this->assertInstanceOf(\RuntimeException::class, new WebAuthnException());
        $this->assertInstanceOf(WebAuthnException::class, new CborException());
        $this->assertInstanceOf(WebAuthnException::class, new InvalidAttestationException());
        $this->assertInstanceOf(WebAuthnException::class, new InvalidAssertionException());
        $this->assertInstanceOf(WebAuthnException::class, new ChallengeExpiredException());
    }

    // ── CBOR Decoder ────────────────────────────────────────

    public function test_cbor_decode_unsigned_integer(): void
    {
        $cbor = new CborDecoder();

        // 0 → 0x00
        $this->assertSame(0, $cbor->decode("\x00"));

        // 1 → 0x01
        $this->assertSame(1, $cbor->decode("\x01"));

        // 23 → 0x17
        $this->assertSame(23, $cbor->decode("\x17"));

        // 24 → 0x18 0x18
        $this->assertSame(24, $cbor->decode("\x18\x18"));

        // 256 → 0x19 0x01 0x00
        $this->assertSame(256, $cbor->decode("\x19\x01\x00"));

        // 65536 → 0x1a 0x00 0x01 0x00 0x00
        $this->assertSame(65536, $cbor->decode("\x1a\x00\x01\x00\x00"));
    }

    public function test_cbor_decode_negative_integer(): void
    {
        $cbor = new CborDecoder();

        // -1 → 0x20
        $this->assertSame(-1, $cbor->decode("\x20"));

        // -7 → 0x26
        $this->assertSame(-7, $cbor->decode("\x26"));

        // -257 → 0x39 0x01 0x00
        $this->assertSame(-257, $cbor->decode("\x39\x01\x00"));
    }

    public function test_cbor_decode_byte_string(): void
    {
        $cbor = new CborDecoder();

        // Empty byte string
        $this->assertSame('', $cbor->decode("\x40"));

        // 4-byte string "test"
        $this->assertSame('test', $cbor->decode("\x44test"));
    }

    public function test_cbor_decode_text_string(): void
    {
        $cbor = new CborDecoder();

        // "hello" → 0x65 "hello"
        $this->assertSame('hello', $cbor->decode("\x65hello"));
    }

    public function test_cbor_decode_array(): void
    {
        $cbor = new CborDecoder();

        // [1, 2, 3] → 0x83 0x01 0x02 0x03
        $result = $cbor->decode("\x83\x01\x02\x03");
        $this->assertSame([1, 2, 3], $result);
    }

    public function test_cbor_decode_map(): void
    {
        $cbor = new CborDecoder();

        // {1: 2, 3: 4} → 0xa2 0x01 0x02 0x03 0x04
        $result = $cbor->decode("\xa2\x01\x02\x03\x04");
        $this->assertSame([1 => 2, 3 => 4], $result);
    }

    public function test_cbor_decode_boolean(): void
    {
        $cbor = new CborDecoder();

        // false → 0xf4, true → 0xf5
        $this->assertFalse($cbor->decode("\xf4"));
        $this->assertTrue($cbor->decode("\xf5"));
    }

    public function test_cbor_decode_null(): void
    {
        $cbor = new CborDecoder();
        $this->assertNull($cbor->decode("\xf6"));
    }

    public function test_cbor_decode_nested_map(): void
    {
        $cbor = new CborDecoder();

        // {"a": [1, 2]} → 0xa1 0x61 0x61 0x82 0x01 0x02
        $result = $cbor->decode("\xa1\x61\x61\x82\x01\x02");
        $this->assertSame(['a' => [1, 2]], $result);
    }

    public function test_cbor_throws_on_empty(): void
    {
        $cbor = new CborDecoder();
        $this->expectException(CborException::class);
        $cbor->decode('');
    }

    public function test_cbor_throws_on_truncated(): void
    {
        $cbor = new CborDecoder();
        $this->expectException(CborException::class);
        $cbor->decode("\x44te"); // Claims 4 bytes, only 2
    }

    // ── COSE Key Parser ─────────────────────────────────────

    public function test_cose_key_ec256_to_pem(): void
    {
        $parser = new CoseKeyParser();

        // Generate a real EC key and extract coordinates
        $ecKey   = openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
        $details = openssl_pkey_get_details($ecKey);

        $coseKey = [
            1  => 2,                            // Key type: EC2
            3  => -7,                           // Algorithm: ES256
            -1 => 1,                            // Curve: P-256
            -2 => $details['ec']['x'],          // x coordinate (real)
            -3 => $details['ec']['y'],          // y coordinate (real)
        ];

        $pem = $parser->coseKeyToPem($coseKey, CoseAlgorithm::ES256);

        $this->assertStringContainsString('-----BEGIN PUBLIC KEY-----', $pem);
        $this->assertStringContainsString('-----END PUBLIC KEY-----', $pem);

        // Verify it's a valid PEM that OpenSSL can parse
        $key = openssl_pkey_get_public($pem);
        $this->assertNotFalse($key);
    }

    public function test_cose_key_rsa_to_pem(): void
    {
        $parser = new CoseKeyParser();

        // Generate a real RSA key for testing
        $rsa = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        $details = openssl_pkey_get_details($rsa);

        $coseKey = [
            1  => 3,                          // Key type: RSA
            3  => -257,                       // Algorithm: RS256
            -1 => $details['rsa']['n'],       // Modulus
            -2 => $details['rsa']['e'],       // Exponent
        ];

        $pem = $parser->coseKeyToPem($coseKey, CoseAlgorithm::RS256);

        $this->assertStringContainsString('-----BEGIN PUBLIC KEY-----', $pem);
        $key = openssl_pkey_get_public($pem);
        $this->assertNotFalse($key);
    }

    public function test_cose_key_unsupported_type(): void
    {
        $parser = new CoseKeyParser();
        $this->expectException(WebAuthnException::class);
        $parser->coseKeyToPem([1 => 99], CoseAlgorithm::ES256);
    }

    public function test_ec_signature_verification(): void
    {
        $parser = new CoseKeyParser();

        // Generate an EC P-256 key
        $key     = openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
        $details = openssl_pkey_get_details($key);
        $pem     = $details['key'];

        // Sign some data
        $data = 'test data to sign';
        openssl_sign($data, $signature, $key, OPENSSL_ALGO_SHA256);

        // Verify using our parser (DER-format signature)
        $result = $parser->verify($pem, $data, $signature, CoseAlgorithm::ES256);
        $this->assertTrue($result);
    }

    public function test_verification_rejects_wrong_data(): void
    {
        $parser = new CoseKeyParser();

        $key     = openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
        $details = openssl_pkey_get_details($key);
        $pem     = $details['key'];

        $data = 'original data';
        openssl_sign($data, $signature, $key, OPENSSL_ALGO_SHA256);

        $result = $parser->verify($pem, 'tampered data', $signature, CoseAlgorithm::ES256);
        $this->assertFalse($result);
    }

    // ── In-Memory Storage ───────────────────────────────────

    public function test_credential_repository(): void
    {
        $repo = new InMemoryCredentialRepository();

        $source = new PublicKeyCredentialSource(
            credentialId: 'cred-1',
            publicKeyPem: 'PEM',
            algorithm: CoseAlgorithm::ES256,
            userHandle: 'user-1',
        );

        $repo->save($source);

        $found = $repo->findById('cred-1');
        $this->assertNotNull($found);
        $this->assertSame('PEM', $found->publicKeyPem);

        $byUser = $repo->findByUserHandle('user-1');
        $this->assertCount(1, $byUser);
    }

    public function test_credential_repository_update_sign_count(): void
    {
        $repo   = new InMemoryCredentialRepository();
        $source = new PublicKeyCredentialSource('c1', 'PEM', CoseAlgorithm::ES256, 'u1', signCount: 0);
        $repo->save($source);

        $repo->updateSignCount('c1', 42);
        $found = $repo->findById('c1');
        $this->assertSame(42, $found->signCount);
    }

    public function test_credential_repository_delete(): void
    {
        $repo   = new InMemoryCredentialRepository();
        $source = new PublicKeyCredentialSource('c1', 'PEM', CoseAlgorithm::ES256, 'u1');
        $repo->save($source);
        $repo->delete('c1');

        $this->assertNull($repo->findById('c1'));
    }

    public function test_challenge_storage(): void
    {
        $storage = new InMemoryChallengeStorage();

        $storage->store('key1', 'challenge-data', 300);
        $result = $storage->consume('key1');

        $this->assertSame('challenge-data', $result);

        // Second consume should return null (single-use)
        $this->assertNull($storage->consume('key1'));
    }

    public function test_challenge_storage_returns_null_for_missing(): void
    {
        $storage = new InMemoryChallengeStorage();
        $this->assertNull($storage->consume('nonexistent'));
    }

    // ── WebAuthnService ─────────────────────────────────────

    public function test_generate_registration_options(): void
    {
        $service = $this->createService();
        $user    = new UserEntity('user-1', 'john@example.com', 'John');

        $options = $service->generateRegistrationOptions($user);

        $this->assertInstanceOf(CreationOptions::class, $options);
        $this->assertSame('example.com', $options->rp->id);
        $this->assertSame('user-1', $options->user->id);
        $this->assertSame(32, strlen($options->challenge));
    }

    public function test_generate_registration_options_excludes_existing(): void
    {
        $credRepo = new InMemoryCredentialRepository();
        $credRepo->save(new PublicKeyCredentialSource(
            'existing-cred', 'PEM', CoseAlgorithm::ES256, 'user-1',
        ));

        $service = $this->createService(credRepo: $credRepo);
        $user    = new UserEntity('user-1', 'john@example.com', 'John');

        $options = $service->generateRegistrationOptions($user);
        $this->assertCount(1, $options->excludeCredentials);
    }

    public function test_generate_authentication_options(): void
    {
        $credRepo = new InMemoryCredentialRepository();
        $credRepo->save(new PublicKeyCredentialSource(
            'cred-1', 'PEM', CoseAlgorithm::ES256, 'user-1',
        ));

        $service = $this->createService(credRepo: $credRepo);
        $options = $service->generateAuthenticationOptions('user-1');

        $this->assertInstanceOf(RequestOptions::class, $options);
        $this->assertSame('example.com', $options->rpId);
        $this->assertCount(1, $options->allowCredentials);
    }

    public function test_generate_authentication_options_anonymous(): void
    {
        $service = $this->createService();
        $options = $service->generateAuthenticationOptions();

        $this->assertEmpty($options->allowCredentials);
    }

    public function test_verify_registration_challenge_expired(): void
    {
        $service = $this->createService();

        // No challenge stored
        $this->expectException(ChallengeExpiredException::class);
        $service->verifyRegistration('user-1', [
            'clientDataJSON'    => base64_encode('{}'),
            'attestationObject' => base64_encode(''),
            'id'                => base64_encode('cred-1'),
        ]);
    }

    public function test_verify_authentication_credential_not_found(): void
    {
        $challengeStore = new InMemoryChallengeStorage();
        $challengeStore->store('auth:user-1', 'challenge');

        $service = $this->createService(challengeStore: $challengeStore);

        $this->expectException(InvalidAssertionException::class);
        $this->expectExceptionMessage('Credential not found');

        $service->verifyAuthentication([
            'id'                => $this->base64UrlEncode('nonexistent'),
            'clientDataJSON'    => $this->base64UrlEncode('{}'),
            'authenticatorData' => $this->base64UrlEncode(''),
            'signature'         => $this->base64UrlEncode(''),
        ], 'user-1');
    }

    public function test_service_rp_property(): void
    {
        $service = $this->createService();
        $this->assertSame('example.com', $service->rp->id);
        $this->assertSame('Example App', $service->rp->name);
    }

    public function test_service_get_credentials(): void
    {
        $credRepo = new InMemoryCredentialRepository();
        $credRepo->save(new PublicKeyCredentialSource('c1', 'PEM', CoseAlgorithm::ES256, 'u1'));
        $credRepo->save(new PublicKeyCredentialSource('c2', 'PEM', CoseAlgorithm::RS256, 'u1'));
        $credRepo->save(new PublicKeyCredentialSource('c3', 'PEM', CoseAlgorithm::ES256, 'u2'));

        $service = $this->createService(credRepo: $credRepo);

        $this->assertCount(2, $service->getCredentials('u1'));
        $this->assertCount(1, $service->getCredentials('u2'));
        $this->assertCount(0, $service->getCredentials('u3'));
    }

    public function test_service_delete_credential(): void
    {
        $credRepo = new InMemoryCredentialRepository();
        $credRepo->save(new PublicKeyCredentialSource('c1', 'PEM', CoseAlgorithm::ES256, 'u1'));

        $service = $this->createService(credRepo: $credRepo);
        $service->deleteCredential('c1');

        $this->assertCount(0, $service->getCredentials('u1'));
    }

    // ── Attribute ────────────────────────────────────────────

    public function test_passkey_attribute(): void
    {
        $attr = new Passkey();
        $this->assertSame('preferred', $attr->userVerification);
    }

    public function test_passkey_attribute_required(): void
    {
        $attr = new Passkey(userVerification: 'required');
        $this->assertSame('required', $attr->userVerification);
    }

    // ── COSE Key Parser — OKP/EdDSA Support ─────────────────

    public function test_cose_key_okp_requires_eddsa_algorithm(): void
    {
        $parser = new CoseKeyParser();
        $this->expectException(WebAuthnException::class);
        $this->expectExceptionMessage('OKP key type requires EdDSA algorithm');
        $parser->coseKeyToPem([1 => 1, -2 => str_repeat("\x01", 32)], CoseAlgorithm::ES256);
    }

    public function test_cose_key_okp_missing_x(): void
    {
        $parser = new CoseKeyParser();
        $this->expectException(WebAuthnException::class);
        $this->expectExceptionMessage('missing x coordinate');
        $parser->coseKeyToPem([1 => 1], CoseAlgorithm::EdDSA);
    }

    public function test_cose_key_okp_wrong_length(): void
    {
        $parser = new CoseKeyParser();
        $this->expectException(WebAuthnException::class);
        $this->expectExceptionMessage('expected 32 bytes');
        $parser->coseKeyToPem([1 => 1, -2 => str_repeat("\x01", 16)], CoseAlgorithm::EdDSA);
    }

    public function test_cose_key_okp_valid_ed25519_produces_pem(): void
    {
        $parser = new CoseKeyParser();
        $pem = $parser->coseKeyToPem([1 => 1, -2 => str_repeat("\x42", 32)], CoseAlgorithm::EdDSA);
        $this->assertStringContainsString('BEGIN PUBLIC KEY', $pem);
        $this->assertStringContainsString('END PUBLIC KEY', $pem);
    }

    public function test_cose_key_ec_missing_coordinates(): void
    {
        $parser = new CoseKeyParser();
        $this->expectException(WebAuthnException::class);
        $this->expectExceptionMessage('missing x/y coordinates');
        $parser->coseKeyToPem([1 => 2], CoseAlgorithm::ES256);
    }

    public function test_cose_key_rsa_missing_modulus(): void
    {
        $parser = new CoseKeyParser();
        $this->expectException(WebAuthnException::class);
        $this->expectExceptionMessage('missing n/e');
        $parser->coseKeyToPem([1 => 3], CoseAlgorithm::RS256);
    }

    public function test_cose_key_unsupported_type_throws(): void
    {
        $parser = new CoseKeyParser();
        $this->expectException(WebAuthnException::class);
        $this->expectExceptionMessage('Unsupported COSE key type: 99');
        $parser->coseKeyToPem([1 => 99], CoseAlgorithm::ES256);
    }

    // ── CBOR Decoder — Edge Cases ────────────────────────────

    public function test_cbor_decode_float32(): void
    {
        $cbor   = new CborDecoder();
        $result = $cbor->decode("\xfa" . pack('G', 1.5));
        $this->assertEqualsWithDelta(1.5, $result, 0.001);
    }

    public function test_cbor_decode_float64(): void
    {
        $cbor   = new CborDecoder();
        $result = $cbor->decode("\xfb" . pack('E', 3.14));
        $this->assertEqualsWithDelta(3.14, $result, 0.001);
    }

    public function test_cbor_decode_tag_wraps_value(): void
    {
        $cbor   = new CborDecoder();
        // Tag 1 (0xc1) wrapping integer 42 (0x18 0x2a)
        $result = $cbor->decode("\xc1\x18\x2a");
        $this->assertSame(42, $result);
    }

    public function test_cbor_decode_uint64(): void
    {
        $cbor   = new CborDecoder();
        // 4294967296 = 2^32, encoded as 0x1b 0x00 0x00 0x00 0x01 0x00 0x00 0x00 0x00
        $result = $cbor->decode("\x1b\x00\x00\x00\x01\x00\x00\x00\x00");
        $this->assertSame(4294967296, $result);
    }

    public function test_cbor_unsupported_simple_throws(): void
    {
        $cbor = new CborDecoder();
        // 0xe0 = major 7, additional 0 → unsupported simple value 0
        $this->expectException(CborException::class);
        $cbor->decode("\xe0");
    }

    // ── Service — Configurable Origins ──────────────────────

    public function test_service_allowed_origin_accepted(): void
    {
        $service = $this->createService(allowedOrigins: ['http://localhost:3000']);
        $this->assertSame('example.com', $service->rp->id);
    }

    // ── Helpers ──────────────────────────────────────────────

    private function createService(
        ?InMemoryCredentialRepository $credRepo = null,
        ?InMemoryChallengeStorage $challengeStore = null,
        array $allowedOrigins = [],
    ): WebAuthnService {
        return new WebAuthnService(
            rp: new RelyingParty($this->rpId, $this->rpName),
            credentials: $credRepo ?? new InMemoryCredentialRepository(),
            challenges: $challengeStore ?? new InMemoryChallengeStorage(),
            allowedOrigins: $allowedOrigins,
        );
    }

    private function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }
}
