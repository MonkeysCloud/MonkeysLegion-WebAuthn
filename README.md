# MonkeysLegion WebAuthn

Full FIDO2/WebAuthn authentication — registration, assertion, CBOR decoding, and attestation verification for the MonkeysLegion framework. Zero external dependencies.

## Features

| Feature | Status |
|---|---|
| **Full Registration Flow** | Challenge generation → attestation verification → credential persistence |
| **Full Authentication Flow** | Challenge generation → signature verification → sign count validation |
| **CBOR Decoder** | RFC 7049 compliant, limited to WebAuthn structures for security |
| **COSE Key Parser** | EC2 (P-256, P-384, P-521) and RSA key → PEM conversion |
| **Signature Verification** | OpenSSL-based, raw EC (r‖s) → DER auto-conversion |
| **Attestation Formats** | `none`, `packed` (self-attestation), `fido-u2f` |
| **Cloned Authenticator Detection** | Sign count regression check |
| **Passkey Support** | Discoverable credentials via `ResidentKey::Required` |
| **Attribute** | `#[Passkey]` for route/controller decoration |
| **PHP 8.4 Native** | Property hooks, backed enums, `readonly` DTOs |

## Requirements

- **PHP 8.4** or higher
- `ext-openssl`
- `ext-json`

## Installation

```bash
composer require monkeyscloud/monkeyslegion-webauthn:dev-1.0.0
```

## Architecture

```
src/
├── Attribute/          # #[Passkey]
├── Contract/           # CredentialRepositoryInterface, ChallengeStorageInterface
├── Crypto/             # CborDecoder, CoseKeyParser
├── DTO/                # RelyingParty, UserEntity, PublicKeyCredentialSource, CreationOptions, RequestOptions
├── Enum/               # CoseAlgorithm, AttestationConveyance, AuthenticatorAttachment, UserVerification, ResidentKey
├── Exception/          # WebAuthnException, CborException, InvalidAttestationException, InvalidAssertionException, ChallengeExpiredException
├── Service/            # WebAuthnService
└── Storage/            # InMemoryCredentialRepository, InMemoryChallengeStorage
```

## Quick Start

### Setup

```php
use MonkeysLegion\WebAuthn\DTO\RelyingParty;
use MonkeysLegion\WebAuthn\Service\WebAuthnService;
use MonkeysLegion\WebAuthn\Storage\InMemoryCredentialRepository;
use MonkeysLegion\WebAuthn\Storage\InMemoryChallengeStorage;

$service = new WebAuthnService(
    rp: new RelyingParty(id: 'example.com', name: 'Example App'),
    credentials: new InMemoryCredentialRepository(),  // Use your DB implementation in production
    challenges: new InMemoryChallengeStorage(),        // Use Redis/session in production
);
```

### Registration (Passkey Enrollment)

```php
use MonkeysLegion\WebAuthn\DTO\UserEntity;

// Step 1: Generate options (send to browser)
$user = new UserEntity(
    id: (string) $dbUser->id,
    name: $dbUser->email,
    displayName: $dbUser->name,
);
$options = $service->generateRegistrationOptions($user);

// → Send $options->toArray() as JSON to the browser
// → Browser calls navigator.credentials.create(options)

// Step 2: Verify the browser response
$credential = $service->verifyRegistration(
    userHandle: (string) $dbUser->id,
    response: [
        'clientDataJSON'    => $request->input('clientDataJSON'),
        'attestationObject' => $request->input('attestationObject'),
        'id'                => $request->input('id'),
    ],
);

// $credential is persisted automatically via CredentialRepositoryInterface
```

### Authentication (Passkey Login)

```php
// Step 1: Generate options (send to browser)
$options = $service->generateAuthenticationOptions(
    userHandle: (string) $dbUser->id,  // null for discoverable credentials
);

// → Send $options->toArray() as JSON to the browser
// → Browser calls navigator.credentials.get(options)

// Step 2: Verify the browser response
$credential = $service->verifyAuthentication(
    response: [
        'clientDataJSON'    => $request->input('clientDataJSON'),
        'authenticatorData' => $request->input('authenticatorData'),
        'signature'         => $request->input('signature'),
        'id'                => $request->input('id'),
    ],
    userHandle: (string) $dbUser->id,
);

// Authentication succeeded — $credential->userHandle identifies the user
```

### Credential Management

```php
// List user's credentials
$credentials = $service->getCredentials($userId);

// Delete a credential
$service->deleteCredential($credentialId);
```

### Route Attribute

```php
use MonkeysLegion\WebAuthn\Attribute\Passkey;

#[Passkey(userVerification: 'required')]
class SecureController
{
    // Requires WebAuthn/passkey authentication with biometric
}
```

## Security Features

- **CSPRNG challenges** — 32 bytes from `random_bytes()`
- **Single-use challenges** — consumed immediately on verification
- **RP ID hash validation** — prevents phishing to wrong domains
- **Sign count regression detection** — alerts on cloned authenticators
- **Timing-safe comparisons** — `hash_equals` for all challenge/token checks
- **Limited CBOR decoder** — only decodes WebAuthn structures, reduced attack surface
- **Attestation verification** — packed (self-attestation) and fido-u2f formats

## Standalone durable credential storage

`SqliteCredentialRepository` requires 64-bit PHP with `pdo_sqlite` and SQLite
3.24 or newer. Apply `resources/sql/sqlite-credentials.sql` once through your
migration system. Use a persistent database outside the web root and restrict
access to that file and its backups.

```php
use MonkeysLegion\WebAuthn\Storage\SqliteCredentialRepository;

$pdo = new PDO('sqlite:/path/to/passkeys.sqlite', options: [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_TIMEOUT => 5,
]);
$repository = new SqliteCredentialRepository($pdo, $trustedTenantId, $canonicalRpId);
```

Scope identifiers are matched exactly. Resolve them from trusted configuration
or server-side tenant context, not request payloads. Within a tenant and RP,
`register()` inserts only; duplicate credential IDs cannot replace an existing
registration. IDs and handles passed to the repository are raw bytes.
`deleteForUser()` requires both the credential ID and its owner's handle.

`findById()` and `findByUserHandle()` return detached snapshots with opaque
revisions. A caller uses the revision from the snapshot it verified when calling
`compareAndSwapSignCount()`. The counter must increase, except `0 → 0` for
counterless authenticators. Even then, a successful update changes the revision
so two writes using the same snapshot cannot both succeed. A `false` result is
not authentication success; do not retry it against a fresh snapshot to make a
stale verification pass. Database failures throw. If the caller owns a
transaction, it must commit before treating a write as durable.

This storage contract is intentionally separate from the legacy
`CredentialRepositoryInterface`. It is not a drop-in adapter for the current
`WebAuthnService`; installing it does not enable passkey authentication or
replace single-use challenge storage.

## Legacy storage examples

### Credential Repository (Database)

```php
use MonkeysLegion\WebAuthn\Contract\CredentialRepositoryInterface;
use MonkeysLegion\WebAuthn\DTO\PublicKeyCredentialSource;

final class DatabaseCredentialRepository implements CredentialRepositoryInterface
{
    public function __construct(private readonly PDO $pdo) {}

    public function findById(string $credentialId): ?PublicKeyCredentialSource
    {
        $stmt = $this->pdo->prepare(
            'SELECT * FROM webauthn_credentials WHERE credential_id = ?'
        );
        $stmt->execute([base64_encode($credentialId)]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        return $row ? PublicKeyCredentialSource::fromArray($row) : null;
    }

    // ... implement remaining methods
}
```

### Challenge Storage (Session/Redis)

```php
use MonkeysLegion\WebAuthn\Contract\ChallengeStorageInterface;

final class SessionChallengeStorage implements ChallengeStorageInterface
{
    public function store(string $key, string $challenge, int $ttl = 300): void
    {
        $_SESSION["webauthn:{$key}"] = [
            'challenge'  => base64_encode($challenge),
            'expires_at' => time() + $ttl,
        ];
    }

    public function consume(string $key): ?string
    {
        $entry = $_SESSION["webauthn:{$key}"] ?? null;
        unset($_SESSION["webauthn:{$key}"]);

        if ($entry === null || time() >= $entry['expires_at']) {
            return null;
        }

        return base64_decode($entry['challenge']);
    }
}
```

## Testing

```bash
composer test
# 49 tests, 106 assertions
```

## License

MIT © [MonkeysCloud](https://monkeys.cloud)
