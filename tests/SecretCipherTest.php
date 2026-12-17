<?php
declare(strict_types=1);

namespace Light\Auth\Tests;

use Light\Auth\{ConfirmedTotpEnrollment, LoginService, Policy, SodiumSecretCipher, Status, TotpEnrollment};
use Light\Auth\Contract\SecretCipher;
use Light\Auth\Pdo\PdoUserRepository;
use OTPHP\TOTP;
use PDO;

final class SecretCipherTest extends AuthTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        if (!extension_loaded('sodium')) self::markTestSkipped('ext-sodium required.');
    }

    public function testRandomizedEncryptionAndLegacyStorage(): void
    {
        $cipher = new SodiumSecretCipher(sodium_crypto_secretbox_keygen());
        $confirmed = new ConfirmedTotpEnrollment('42', 'JBSWY3DPEHPK3PXP');
        self::assertSame($confirmed->secret, $confirmed->secretForStorage());
        $encrypted = $confirmed->secretForStorage($cipher);
        self::assertNotSame($confirmed->secretForStorage($cipher), $encrypted);
        self::assertSame($confirmed->secret, $cipher->decrypt($encrypted));
        self::assertSame(['key' => '[redacted]'], $cipher->__debugInfo());
        $this->expectException(\LogicException::class);
        serialize($cipher);
    }

    public function testRejectsShortKeys(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new SodiumSecretCipher('bad');
    }

    public function testRejectsCorruptionPlaintextAndWrongKey(): void
    {
        $cipher = new SodiumSecretCipher(sodium_crypto_secretbox_keygen());
        $secret = 'JBSWY3DPEHPK3PXP';
        $value = $cipher->encrypt($secret);
        $tampered = substr_replace($value, $value[42] === 'A' ? 'B' : 'A', 42, 1);
        $other = new SodiumSecretCipher(sodium_crypto_secretbox_keygen());
        foreach ([$secret, 'sb1:!', 'sb1:AAAA', $value . ' ', $tampered, $other->encrypt($secret)] as $invalid) {
            try {
                $cipher->decrypt($invalid);
                self::fail('Invalid secret accepted.');
            } catch (\UnexpectedValueException $e) {
                self::assertSame('Invalid encrypted TOTP secret.', $e->getMessage());
            }
        }
    }

    public function testEncryptedEnrollmentAndLogin(): void
    {
        if (!in_array('sqlite', PDO::getAvailableDrivers(), true)) self::markTestSkipped('pdo_sqlite required.');
        $pdo = new PDO('sqlite::memory:');
        $pdo->exec(file_get_contents(dirname(__DIR__) . '/migrations/sqlite.sql'));
        $pdo->prepare("INSERT INTO User (user_id, username, password) VALUES (42,'alice',?)")
            ->execute([password_hash('correct', PASSWORD_BCRYPT, ['cost' => 4])]);
        $cipher = new SodiumSecretCipher(sodium_crypto_secretbox_keygen());
        $users = new PdoUserRepository($pdo, cipher: $cipher);
        self::assertNull($users->findById('42')->totpSecret);
        $enrollment = new TotpEnrollment($users, $this->state, new Policy(), $this->totp, $this->clock);
        $setup = $enrollment->begin('42', 'alice', 'example', 'browser');
        parse_str(parse_url($setup->provisioningUri, PHP_URL_QUERY), $parameters);
        $otp = TOTP::createFromSecret($parameters['secret']);
        $confirmed = $enrollment->confirm('42', $setup->setupToken, $otp->at($this->clock->timestamp), 'browser');
        self::assertNotNull($confirmed);
        $pdo->prepare('UPDATE User SET secret = ? WHERE user_id = ? AND status = 0 AND secret IS NULL')
            ->execute([$confirmed->secretForStorage($cipher), $confirmed->userId]);
        self::assertNotSame($confirmed->secret, $pdo->query('SELECT secret FROM User')->fetchColumn());
        self::assertSame($confirmed->secret, $users->findByUsername('alice')->totpSecret);
        $this->clock->timestamp += 30;
        $login = new LoginService($users, $this->limiter, $this->challenges, $this->totp, $this->clock);
        $result = $login->password('alice', 'correct', 'ip', 'browser');
        self::assertSame(Status::SecondFactorRequired, $result->status);
        self::assertSame(Status::Authenticated, $login->secondFactor(
            $result->challengeToken, $otp->at($this->clock->timestamp), 'ip', 'browser'
        )->status);
        $pdo->exec("UPDATE User SET secret = ''");
        self::assertNull($users->findById('42')->totpSecret);
        $pdo->exec("UPDATE User SET secret = 'broken'");
        $this->expectException(\UnexpectedValueException::class);
        $login->password('alice', 'correct', 'ip', 'browser');
    }

    public function testCustomCipherCannotStoreEmptyValue(): void
    {
        $cipher = $this->createStub(SecretCipher::class);
        $cipher->method('encrypt')->willReturn('');
        $this->expectException(\UnexpectedValueException::class);
        (new ConfirmedTotpEnrollment('42', 'secret'))->secretForStorage($cipher);
    }
}
