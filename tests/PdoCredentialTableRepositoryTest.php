<?php
declare(strict_types=1);

namespace Light\Auth\Tests;

use Light\Auth\Pdo\{PdoCredentialRepository, PdoCredentialTableRepository};
use Light\Auth\WebAuthn\StoredCredential;
use PDO;
use PHPUnit\Framework\TestCase;

final class PdoCredentialTableRepositoryTest extends TestCase
{
    private PDO $pdo;
    private PdoCredentialTableRepository $repo;

    protected function setUp(): void
    {
        if (!in_array('sqlite', PDO::getAvailableDrivers(), true)) {
            self::markTestSkipped('pdo_sqlite required.');
        }
        $this->pdo = new PDO('sqlite::memory:');
        $this->repo = new PdoCredentialTableRepository($this->pdo);
        $this->pdo->exec(file_get_contents(dirname(__DIR__) . '/migrations/credentials-sqlite.sql'));
    }

    public function testBinaryLookupAndOwnerInventoryLeaveFrameworkStorageIntact(): void
    {
        $this->pdo->exec('CREATE TABLE User (user_id INTEGER PRIMARY KEY, credential TEXT)');
        $legacy = '[{"name":"key","credential":{"publicKeyCredentialId":"YWJj"}}]';
        $this->pdo->prepare('INSERT INTO User VALUES (42, ?)')->execute([$legacy]);
        $old = new PdoCredentialRepository($this->pdo, 'User', 'user_id', 'credential', 'credential');
        self::assertSame('42', $old->find('abc')->userId);
        self::assertNull($this->repo->find('abc'));

        $first = new StoredCredential("\0\xffA", '42', '{"counter":1}');
        $second = new StoredCredential("\0\xffa", '42', '{"counter":2}');
        $this->repo->insert($first);
        $this->repo->insert($second);
        $this->repo->insert(new StoredCredential('other', '042', '{}'));
        self::assertEquals($first, $this->repo->find($first->id));
        self::assertEqualsCanonicalizing([$first, $second], $this->repo->forUser('42'));
        self::assertSame([], $this->repo->forUser('unknown'));
        self::assertTrue($this->repo->replace($first, '{"counter":3}'));
        self::assertEquals($second, $this->repo->find($second->id));
        self::assertSame($legacy, $this->pdo->query('SELECT credential FROM User')->fetchColumn());
    }

    public function testDuplicateIdCannotMoveToAnotherAccount(): void
    {
        $this->repo->insert(new StoredCredential('id', 'a', '{}'));
        $this->expectException(\PDOException::class);
        $this->repo->insert(new StoredCredential('id', 'b', '{}'));
    }

    public function testMappedColumnsRejectStaleAndWrongOwnerUpdates(): void
    {
        $this->pdo->exec('CREATE TABLE keys_test (id BLOB PRIMARY KEY, owner TEXT, payload TEXT)');
        $repo = new PdoCredentialTableRepository($this->pdo, 'keys_test', 'id', 'owner', 'payload');
        $key = new StoredCredential('id', 'a', '{"counter":1}');
        $repo->insert($key);
        self::assertTrue($repo->replace($key, $key->record));
        self::assertFalse($repo->replace(new StoredCredential('id', 'b', $key->record), '{}'));
        self::assertTrue($repo->replace($key, '{"counter":2}'));
        self::assertFalse($repo->replace($key, '{}'));
        self::assertFalse($repo->replace($key, $key->record));
        self::assertSame('{"counter":2}', $repo->find('id')->record);
    }
}
