<?php
declare(strict_types=1);

namespace Light\Auth\Contract;

interface SecretCipher
{
    /** Return a non-empty storage value or throw. */
    public function encrypt(#[\SensitiveParameter] string $secret): string;

    /** Throw on invalid ciphertext. Never fall back to plaintext. */
    public function decrypt(#[\SensitiveParameter] string $encrypted): string;
}
