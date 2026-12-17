<?php
declare(strict_types=1);

namespace Light\Auth\Contract;

interface PasswordHashUpdater
{
    /** Atomically replace the exact previous hash. Return false if it no longer matches. */
    public function updatePasswordHash(
        string $userId,
        #[\SensitiveParameter] string $previousHash,
        #[\SensitiveParameter] string $newHash,
    ): bool;
}
