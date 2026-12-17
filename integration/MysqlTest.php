<?php
declare(strict_types=1);

namespace Light\Auth\Tests;

use Light\Auth\Pdo\{PdoCredentialRepository, PdoCredentialTableRepository, PdoPasswordHashUpdater, PdoUserRepository};
use Light\Auth\WebAuthn\StoredCredential;
use Light\Auth\SodiumSecretCipher;
use OTPHP\TOTP;
use PDO;
use PHPUnit\Framework\TestCase;

final class MysqlTest extends TestCase
{
    public function testCredentialStorageOnFreshMysqlDatabase(): void
    {
        $port = filter_var(getenv('LIGHT_AUTH_MYSQL_PORT'), FILTER_VALIDATE_INT);
        self::assertIsInt($port, 'Set LIGHT_AUTH_MYSQL_PORT to the disposable MySQL service port.');
        $pdo = new PDO("mysql:host=127.0.0.1;port=$port;dbname=light_auth_ci;charset=utf8mb4", 'ci', 'ci', [
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        ]);
        $pdo->exec(file_get_contents(__DIR__ . '/../migrations/mysql.sql'));
        $pdo->prepare('INSERT INTO User (user_id, username, credential) VALUES (?, ?, ?)')->execute([
            42, 'alice', '[{"name":"key","credential":{"publicKeyCredentialId":"YWJj","counter":1}}]',
        ]);
        self::assertSame('42', (new PdoUserRepository($pdo))->findByUsername('alice')->id);
        $pdo->exec("UPDATE User SET password = 'Old' WHERE user_id = 42");
        $writer = new PdoPasswordHashUpdater($pdo);
        self::assertFalse($writer->updatePasswordHash('42', 'old', 'other'));
        self::assertTrue($writer->updatePasswordHash('42', 'Old', 'new'));
        self::assertFalse($writer->updatePasswordHash('42', 'Old', 'stale'));
        self::assertSame('new', (new PdoUserRepository($pdo))->findById('42')->passwordHash);
        $cipher = new SodiumSecretCipher(sodium_crypto_secretbox_keygen());
        $secret = TOTP::generate()->getSecret();
        $encrypted = $cipher->encrypt($secret);
        $pdo->prepare('UPDATE User SET secret = ? WHERE user_id = 42')->execute([$encrypted]);
        self::assertSame($encrypted, $pdo->query('SELECT secret FROM User')->fetchColumn());
        self::assertSame($secret, (new PdoUserRepository($pdo, cipher: $cipher))->findById('42')->totpSecret);
        $legacy = new PdoCredentialRepository($pdo, 'User', 'user_id', 'credential', 'credential');
        $original = $legacy->find('abc');
        self::assertNotNull($original);
        $updated = '{"publicKeyCredentialId":"YWJj","counter":2}';
        self::assertTrue($legacy->replace($original, $updated));
        self::assertFalse($legacy->replace($original, $updated));
        $snapshot = $pdo->query('SELECT credential FROM User')->fetchColumn();

        $pdo->exec(file_get_contents(__DIR__ . '/../migrations/credentials-mysql.sql'));
        $repo = new PdoCredentialTableRepository($pdo);
        self::assertNull($repo->find('abc'));
        $key = new StoredCredential("\0\xffA", '42', '{"counter":1}');
        $repo->insert($key);
        $repo->insert(new StoredCredential("\0\xffa", '43', '{}'));
        self::assertEquals([$key], $repo->forUser('42'));
        self::assertEquals($key, $repo->find($key->id));
        self::assertTrue($repo->replace($key, $key->record));
        self::assertTrue($repo->replace($key, '{"counter":2}'));
        self::assertFalse($repo->replace($key, '{"counter":3}'));
        self::assertSame('{"counter":2}', $repo->find($key->id)->record);
        self::assertSame($snapshot, $pdo->query('SELECT credential FROM User')->fetchColumn());
        try {
            $repo->insert(new StoredCredential($key->id, '43', '{}'));
            self::fail('Duplicate credential ID accepted');
        } catch (\PDOException $error) {
            self::assertSame(1062, $error->errorInfo[1]);
        }
    }
}
