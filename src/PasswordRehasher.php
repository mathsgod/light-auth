<?php
declare(strict_types=1);

namespace Light\Auth;

use Light\Auth\Contract\PasswordHashUpdater;

final readonly class PasswordRehasher
{
    /** @param array<string, int> $options */
    public function __construct(
        private PasswordHashUpdater $updater,
        private string $algorithm = PASSWORD_DEFAULT,
        private array $options = [],
    ) {
        if (!in_array($algorithm, password_algos(), true)) {
            throw new \InvalidArgumentException('Unsupported password hashing algorithm.');
        }
    }

    public function prepare(#[\SensitiveParameter] string $password, #[\SensitiveParameter] string $hash): ?string
    {
        if (!password_needs_rehash($hash, $this->algorithm, $this->options)) {
            return null;
        }

        $current = password_get_info($hash);
        // Mixed PHP versions may have different default costs. Never lower bcrypt cost.
        if ($this->algorithm === PASSWORD_BCRYPT) {
            if ($current['algo'] !== PASSWORD_BCRYPT ||
                $current['options']['cost'] >= ($this->options['cost'] ?? PASSWORD_BCRYPT_DEFAULT_COST)) {
                return null;
            }
        }
        if ($current['algo'] === PASSWORD_BCRYPT && (strlen($password) > 72 || str_contains($password, "\0"))) {
            return null;
        }
        if ($current['algoName'] === 'argon2id' && $this->algorithm === 'argon2i') {
            return null;
        }
        if (in_array($current['algoName'], ['argon2i', 'argon2id'], true)) {
            foreach (['memory_cost', 'time_cost'] as $option) {
                $default = $option === 'memory_cost' ? PASSWORD_ARGON2_DEFAULT_MEMORY_COST : PASSWORD_ARGON2_DEFAULT_TIME_COST;
                if ($current['options'][$option] > ($this->options[$option] ?? $default)) {
                    return null;
                }
            }
        }
        return password_hash($password, $this->algorithm, $this->options);
    }

    public function apply(User $user, #[\SensitiveParameter] string $newHash): bool
    {
        return $user->passwordHash !== null
            && $this->updater->updatePasswordHash($user->id, $user->passwordHash, $newHash);
    }
}
