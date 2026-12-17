<?php
declare(strict_types=1);

namespace Light\Auth\Pdo;

use Light\Auth\Contract\CredentialInventory;
use Light\Auth\WebAuthn\StoredCredential;
use PDO;

final readonly class PdoCredentialTableRepository implements CredentialInventory
{
    private string $table;
    private string $id;
    private string $owner;
    private string $record;

    public function __construct(
        private PDO $pdo,
        string $table = 'UserCredential',
        string $credentialIdColumn = 'credential_id',
        string $userIdColumn = 'user_id',
        string $credentialColumn = 'credential',
    ) {
        $this->table = UserMapping::quote($table);
        $this->id = UserMapping::quote($credentialIdColumn);
        $this->owner = UserMapping::quote($userIdColumn);
        $this->record = UserMapping::quote($credentialColumn);
        if ($pdo->getAttribute(PDO::ATTR_ERRMODE) !== PDO::ERRMODE_EXCEPTION) {
            throw new \InvalidArgumentException('Use PDO::ERRMODE_EXCEPTION for credential storage.');
        }
    }

    public function find(string $credentialId): ?StoredCredential
    {
        $query = $this->pdo->prepare(
            "SELECT $this->owner, $this->record FROM $this->table WHERE $this->id = ?"
        );
        $query->bindValue(1, $credentialId, PDO::PARAM_LOB);
        $query->execute();
        $row = $query->fetch(PDO::FETCH_NUM);
        return $row === false ? null : new StoredCredential($credentialId, (string) $row[0], $row[1]);
    }

    /** @return list<StoredCredential> */
    public function forUser(string $userId): array
    {
        $query = $this->pdo->prepare(
            "SELECT $this->id, $this->record FROM $this->table WHERE $this->owner = ?"
        );
        $query->execute([$userId]);
        $credentials = [];
        while ($row = $query->fetch(PDO::FETCH_NUM)) {
            $credentials[] = new StoredCredential($row[0], $userId, $row[1]);
        }
        return $credentials;
    }

    /** Call inside the application's enrollment transaction after rechecking the account. */
    public function insert(StoredCredential $credential): void
    {
        $query = $this->pdo->prepare(
            "INSERT INTO $this->table ($this->id, $this->owner, $this->record) VALUES (?, ?, ?)"
        );
        $query->bindValue(1, $credential->id, PDO::PARAM_LOB);
        $query->bindValue(2, $credential->userId);
        $query->bindValue(3, $credential->record);
        $query->execute();
    }

    public function replace(StoredCredential $previous, string $updatedRecord): bool
    {
        // MySQL may report zero changed rows for an unchanged signature counter.
        if ($updatedRecord === $previous->record) {
            $current = $this->find($previous->id);
            return $current !== null && $current->userId === $previous->userId
                && $current->record === $previous->record;
        }

        $query = $this->pdo->prepare(
            "UPDATE $this->table SET $this->record = ?
             WHERE $this->id = ? AND $this->owner = ? AND $this->record = ?"
        );
        $query->bindValue(1, $updatedRecord);
        $query->bindValue(2, $previous->id, PDO::PARAM_LOB);
        $query->bindValue(3, $previous->userId);
        $query->bindValue(4, $previous->record);
        $query->execute();
        return $query->rowCount() === 1;
    }
}
