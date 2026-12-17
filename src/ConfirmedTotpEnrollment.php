<?php
declare(strict_types=1);

namespace Light\Auth;

use Light\Auth\Contract\SecretCipher;

/** Server-side result for persistence; never return the confirmed secret to the browser. */
final readonly class ConfirmedTotpEnrollment
{
    public function __construct(
        public string $userId,
        #[\SensitiveParameter] public string $secret,
    ) {}

    public function secretForStorage(?SecretCipher $cipher = null): string
    {
        $value = $cipher === null ? $this->secret : $cipher->encrypt($this->secret);
        if ($value === '') throw new \UnexpectedValueException('Empty TOTP storage value.');
        return $value;
    }

    /** @return array<string, string> */
    public function __debugInfo(): array
    {
        return ['userId' => $this->userId, 'secret' => '[redacted]'];
    }
}
