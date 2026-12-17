<?php
declare(strict_types=1);

namespace Light\Auth;

use Light\Auth\Contract\SecretCipher;

final readonly class SodiumSecretCipher implements SecretCipher
{
    private const PREFIX = 'sb1:';

    public function __construct(#[\SensitiveParameter] private string $key)
    {
        if (!extension_loaded('sodium')) {
            throw new \LogicException('SodiumSecretCipher requires ext-sodium.');
        }
        if (strlen($key) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new \InvalidArgumentException('Expected a 32-byte binary secretbox key.');
        }
    }

    public function encrypt(#[\SensitiveParameter] string $secret): string
    {
        if ($secret === '') throw new \InvalidArgumentException('Empty TOTP secret.');
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        return self::PREFIX . base64_encode($nonce . sodium_crypto_secretbox($secret, $nonce, $this->key));
    }

    public function decrypt(#[\SensitiveParameter] string $encrypted): string
    {
        $payload = substr($encrypted, strlen(self::PREFIX));
        $bytes = base64_decode($payload, true);
        $size = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
        if (!str_starts_with($encrypted, self::PREFIX) || $bytes === false ||
            strlen($bytes) <= $size + SODIUM_CRYPTO_SECRETBOX_MACBYTES || base64_encode($bytes) !== $payload) {
            throw new \UnexpectedValueException('Invalid encrypted TOTP secret.');
        }
        $secret = sodium_crypto_secretbox_open(substr($bytes, $size), substr($bytes, 0, $size), $this->key);
        if ($secret === false) throw new \UnexpectedValueException('Invalid encrypted TOTP secret.');
        return $secret;
    }

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['key' => '[redacted]'];
    }

    /** @return never */
    public function __serialize(): array
    {
        throw new \LogicException('Cannot serialize a secret key.');
    }
}
