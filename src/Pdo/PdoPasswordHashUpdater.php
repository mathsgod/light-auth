<?php
declare(strict_types=1);

namespace Light\Auth\Pdo;

use Light\Auth\Contract\PasswordHashUpdater;
use PDO;

final readonly class PdoPasswordHashUpdater implements PasswordHashUpdater
{
    public function __construct(private PDO $pdo, private UserMapping $mapping = new UserMapping()) {}

    public function updatePasswordHash(
        string $userId,
        #[\SensitiveParameter] string $previousHash,
        #[\SensitiveParameter] string $newHash,
    ): bool {
        $table = UserMapping::quote($this->mapping->table);
        $id = UserMapping::quote($this->mapping->id);
        $hash = UserMapping::quote($this->mapping->passwordHash);
        $match = $this->pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql'
            ? "BINARY $hash = BINARY ?" : "$hash COLLATE BINARY = ?";
        $query = $this->pdo->prepare("UPDATE $table SET $hash = ? WHERE $id = ? AND $match");
        $query->execute([$newHash, $userId, $previousHash]);
        return $query->rowCount() === 1;
    }
}
