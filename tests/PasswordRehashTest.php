<?php
declare(strict_types=1);

namespace Light\Auth\Tests;

use Light\Auth\{LoginService, PasswordRehasher, Status};
use Light\Auth\Pdo\{PdoPasswordHashUpdater, PdoUserRepository, UserMapping};
use Light\Auth\Event\{LoginSucceeded, PasswordRehashed};
use OTPHP\TOTP;
use PDO;

final class PasswordRehashTest extends AuthTestCase
{
    private PDO $pdo;
    private PdoPasswordHashUpdater $writer;
    private string $original;

    protected function setUp(): void
    {
        parent::setUp();
        if (!in_array('sqlite', PDO::getAvailableDrivers(), true)) self::markTestSkipped('pdo_sqlite required.');
        $this->pdo = new PDO('sqlite::memory:');
        $this->pdo->exec('CREATE TABLE members (id TEXT PRIMARY KEY, username TEXT, hash TEXT COLLATE NOCASE, status INTEGER, secret TEXT, expiry INTEGER)');
        $this->original = password_hash('correct', PASSWORD_BCRYPT, ['cost' => 4]);
        $this->pdo->prepare("INSERT INTO members VALUES ('42','alice',?,0,NULL,NULL)")->execute([$this->original]);
        $mapping = new UserMapping(table: 'members', id: 'id', passwordHash: 'hash', passwordExpiresAt: 'expiry');
        $this->users = new PdoUserRepository($this->pdo, $mapping);
        $this->writer = new PdoPasswordHashUpdater($this->pdo, $mapping);
        $this->login = $this->service(new PasswordRehasher($this->writer, PASSWORD_BCRYPT, ['cost' => 5]));
    }

    private function service(?PasswordRehasher $rehash = null): LoginService
    {
        return new LoginService($this->users, $this->limiter, $this->challenges, $this->totp, $this->clock, rehash: $rehash);
    }

    private function hash(): string
    {
        return $this->users->findById('42')->passwordHash;
    }

    public function testOptInAndOnlyUpgradeOnce(): void
    {
        self::assertSame(Status::Authenticated, $this->service()->password('alice', 'correct', 'ip', 'b')->status);
        self::assertSame($this->original, $this->hash());
        self::assertSame(Status::Authenticated, $this->login->password('alice', 'correct', 'ip', 'b')->status);
        $updated = $this->hash();
        self::assertTrue(password_verify('correct', $updated));
        self::assertSame(5, password_get_info($updated)['options']['cost']);
        self::assertSame(Status::Authenticated, $this->login->password('alice', 'correct', 'ip', 'b')->status);
        self::assertSame($updated, $this->hash());
        self::assertNull((new PasswordRehasher($this->writer, PASSWORD_BCRYPT, ['cost' => 4]))->prepare('correct', $updated));
    }

    public function testRehashEventOnlyAfterAnActualUpgrade(): void
    {
        $dispatcher = new RecordingDispatcher();
        $login = new LoginService(
            $this->users, $this->limiter, $this->challenges, $this->totp, $this->clock,
            rehash: new PasswordRehasher($this->writer, PASSWORD_BCRYPT, ['cost' => 5]),
            dispatcher: $dispatcher,
        );
        $login->password('alice', 'correct', 'ip', 'browser');
        $login->password('alice', 'correct', 'ip', 'browser');
        self::assertEquals([
            new PasswordRehashed('42', 'ip'),
            new LoginSucceeded('42', 'ip', 'password'),
            new LoginSucceeded('42', 'ip', 'password'),
        ], $dispatcher->events);
    }

    public function testRejectedLoginsNeverWrite(): void
    {
        $this->login->password('alice', 'wrong', 'ip', 'b');
        $this->pdo->exec('UPDATE members SET status = 1');
        $this->login->password('alice', 'correct', 'ip', 'b');
        $this->pdo->exec('UPDATE members SET status = 0, expiry = 1');
        $this->login->password('alice', 'correct', 'ip', 'b');
        self::assertSame($this->original, $this->hash());
    }

    public function testTotpMustSucceedBeforeWrite(): void
    {
        $this->pdo->exec("UPDATE members SET secret = 'JBSWY3DPEHPK3PXP'");
        $token = $this->login->password('alice', 'correct', 'ip', 'b')->challengeToken;
        self::assertSame($this->original, $this->hash());
        self::assertSame(Status::InvalidCredentials, $this->login->secondFactor($token, 'bad', 'ip', 'b')->status);
        self::assertSame($this->original, $this->hash());
        $token = $this->login->password('alice', 'correct', 'ip', 'b')->challengeToken;
        $code = TOTP::createFromSecret('JBSWY3DPEHPK3PXP')->at($this->clock->timestamp);
        self::assertSame(Status::Authenticated, $this->login->secondFactor($token, $code, 'ip', 'b')->status);
        self::assertSame(5, password_get_info($this->hash())['options']['cost']);
    }

    public function testExactComparisonAndConcurrentChange(): void
    {
        self::assertFalse($this->writer->updatePasswordHash('42', strtoupper($this->original), 'bad'));
        self::assertTrue($this->writer->updatePasswordHash('42', $this->original, 'changed'));
        self::assertFalse($this->writer->updatePasswordHash('42', $this->original, 'stale'));
        self::assertSame('changed', $this->hash());
    }

    public function testLostUpdateDoesNotAuthenticate(): void
    {
        $writer = $this->createMock(\Light\Auth\Contract\PasswordHashUpdater::class);
        $writer->expects(self::once())->method('updatePasswordHash')
            ->with('42', $this->original, self::isString())->willReturn(false);
        $login = $this->service(new PasswordRehasher($writer, PASSWORD_BCRYPT, ['cost' => 5]));
        self::assertSame(Status::InvalidCredentials, $login->password('alice', 'correct', 'ip', 'b')->status);
    }

    public function testArgonMigrationWhenAvailable(): void
    {
        if (!defined('PASSWORD_ARGON2ID')) {
            self::assertNotContains('argon2id', password_algos());
            return;
        }
        $service = $this->service(new PasswordRehasher($this->writer, PASSWORD_ARGON2ID));
        self::assertSame(Status::Authenticated, $service->password('alice', 'correct', 'ip', 'b')->status);
        self::assertSame('argon2id', password_get_info($this->hash())['algoName']);
        self::assertTrue(password_verify('correct', $this->hash()));
        self::assertNull((new PasswordRehasher($this->writer, PASSWORD_BCRYPT))->prepare('correct', $this->hash()));
    }
}
