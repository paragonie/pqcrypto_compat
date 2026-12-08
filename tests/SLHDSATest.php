<?php
declare(strict_types=1);
namespace ParagonIE\PQCrypto\Tests;

use JsonException;
use ParagonIE\PQCrypto\Compat;
use ParagonIE\PQCrypto\Exception\SLHDSAInternalException;
use ParagonIE\PQCrypto\Util;
use ParagonIE\PQCrypto\Internal\SLHDSA\{
    Operations,
    Params
};
use ParagonIE\PQCrypto\SLHDSA;
use ParagonIE\PQCrypto\SLHDSA\{
    Signature,
    SigningKey,
    VerificationKey
};
use PHPUnit\Framework\Attributes\{
    DataProvider,
    Group
};
use PHPUnit\Framework\TestCase;
use Random\RandomException;

class SLHDSATest extends TestCase
{
    /**
     * @throws JsonException
     */
    private static function vectors(string $kind): array
    {
        $json = file_get_contents(__DIR__ . '/vectors/slhdsa/acvp.json');
        return json_decode($json, true, 512, JSON_THROW_ON_ERROR)[$kind];
    }

    private static function params(string $name): Params
    {
        preg_match('/SLH-DSA-(SHA2|SHAKE)-(128|192|256)(s|f)/', $name, $match);
        return new Params(($match[1] === 'SHA2' ? 'sha2-' : 'shake') . $match[2], $match[3]);
    }

    public static function keygenVectors(): iterable
    {
        foreach (self::vectors('keyGen') as $vector) {
            yield $vector['parameterSet'] => [$vector];
        }
    }

    /**
     * @throws JsonException
     */
    public static function signingVectors(): iterable
    {
        foreach (self::vectors('sigGen') as $vector) {
            yield $vector['parameterSet'] . ($vector['deterministic'] ? '-deterministic' : '-randomized')
                => [$vector];
        }
    }

    /**
     * @throws JsonException
     */
    public static function verificationVectors(): iterable
    {
        foreach (self::vectors('sigVer') as $vector) {
            yield $vector['parameterSet'] . '-' . $vector['signatureInterface'] . '-' . $vector['tcId'] =>
                [$vector];
        }
    }

    #[Group('Slow')]
    #[DataProvider('keygenVectors')]
    public function testAcvpKeygen(array $vector): void
    {
        $params = self::params($vector['parameterSet']);
        $seed = hex2bin($vector['skSeed'] . $vector['skPrf'] . $vector['pkSeed']);
        $keys = (new SLHDSA($params->hash, $params->speed))->keyFromSeed($seed);
        $this->assertSame(strtolower($vector['sk']), bin2hex($keys['signingKey']->bytes()));
        $this->assertSame(strtolower($vector['pk']), bin2hex($keys['verificationKey']->bytes()));
    }

    /**
     * @throws SLHDSAInternalException
     */
    #[Group('Slow')]
    #[DataProvider('signingVectors')]
    public function testAcvpSigning(array $vector): void
    {
        $params = self::params($vector['parameterSet']);
        $sig = Operations::signInternal(
            $params,
            hex2bin($vector['sk']),
            hex2bin($vector['message']),
            isset($vector['additionalRandomness']) ? hex2bin($vector['additionalRandomness']) : null
        );
        $this->assertSame(strtolower($vector['signature']), bin2hex($sig));
    }

    #[DataProvider('verificationVectors')]
    public function testAcvpVerification(array $vector): void
    {
        if (strlen(hex2bin($vector['signature'])) !== self::params($vector['parameterSet'])->signatureLength()) {
            $this->assertFalse($vector['testPassed']);
            $this->expectException(SLHDSAInternalException::class);
        }
        if ($vector['signatureInterface'] === 'external') {
            $params = self::params($vector['parameterSet']);
            $this->assertSame($vector['testPassed'], Compat::slhdsa_verify(
                hex2bin($vector['pk']),
                hex2bin($vector['signature']),
                hex2bin($vector['message']),
                $params->hash,
                $params->speed,
                hex2bin($vector['context'])
            ));
            return;
        }
        $this->assertSame($vector['testPassed'], Operations::verifyInternal(
            self::params($vector['parameterSet']),
            hex2bin($vector['pk']),
            hex2bin($vector['signature']),
            $vector['signatureInterface'] === 'external'
                ? Operations::prepareMessage(hex2bin($vector['message']), hex2bin($vector['context']))
                : hex2bin($vector['message'])
        ));
    }

    public static function parameterSets(): iterable
    {
        foreach (['shake', 'sha2-'] as $hash) {
            foreach ([128, 192, 256] as $level) {
                foreach (['fast', 'small'] as $speed) {
                    yield $hash . $level . '-' . $speed => [$hash . $level, $speed];
                }
            }
        }
    }

    #[DataProvider('parameterSets')]
    public function testSerialization(string $hash, string $speed): void
    {
        $slh = new SLHDSA($hash, $speed);
        $n = $slh->getParams()->n;
        $sk = $slh->importSigningKey(str_repeat('s', 4 * $n));
        $vk = $slh->importVerifyingKey(str_repeat('s', 2 * $n));
        $sig = $slh->importSignature(str_repeat('x', $slh->getParams()->signatureLength()));
        $this->assertSame(str_repeat('s', 4 * $n), $sk->bytes());
        $this->assertSame($vk->bytes(), $sk->getVerificationKey()->bytes());
        $this->assertSame(str_repeat('x', $slh->getParams()->signatureLength()), $sig->bytes());
        $this->assertSame([], $sk->__debugInfo());
        $this->assertFalse($vk->verify($sig, 'message'));
    }

    /**
     * @throws SLHDSAInternalException
     * @throws RandomException
     */
    public function testKeyGen(): void
    {
        $keys = (new SLHDSA('sha2-128', 'fast'))->keyGen();
        $sk = $keys['signingKey'];
        $vk = $keys['verificationKey'];
        $this->assertSame(64, strlen($sk->bytes()));
        $this->assertSame(32, strlen($vk->bytes()));
        $sig = $sk->sign('');
        $this->assertTrue($vk->verify($sig, ''));
        $this->assertSame(
            $sig->bytes(),
            Compat::slhdsa_sign($sk->bytes(), '', 'sha2-128', 'fast')->bytes()
        );
    }

    /**
     * @throws SLHDSAInternalException
     */
    #[Group('Slow')]
    public function testPublicApiWithContext(): void
    {
        $keys = Compat::slhdsa_seed_keypair(str_repeat('s', 48), 'sha2-128', 'fast');
        $sk = $keys['signingKey'];
        $vk = $keys['verificationKey'];
        foreach (['', 'context', str_repeat('c', 255)] as $ctx) {
            $sig = Compat::slhdsa_sign($sk, "message\x00", 'sha2-128', 'fast', $ctx);
            $this->assertSame($sk->sign("message\x00", $ctx)->bytes(), $sig->bytes());
            $this->assertTrue(Compat::slhdsa_verify(
                $vk,
                $sig,
                "message\x00",
                'sha2-128',
                'fast',
                $ctx
            ));
            $this->assertTrue(Compat::slhdsa_verify(
                $vk->bytes(),
                $sig->bytes(),
                "message\x00",
                'sha2-128',
                'fast',
                $ctx
            ));
            $this->assertFalse($vk->verify($sig, 'changed', $ctx));
            $this->assertFalse($vk->verify($sig, "message\x00", $ctx === '' ? 'other' : ''));
            $changed = $sig->bytes();
            $changed[0] = Util::chr(Util::ord($changed[0]) ^ 1);
            $this->assertFalse($vk->verify(
                Signature::fromBytes($changed, 'sha2-128', 'fast'), "message\x00", $ctx)
            );
        }
    }

    /**
     * @throws SLHDSAInternalException
     */
    #[DataProvider('parameterSets')]
    public function testExtensionInterop(string $hash, string $speed): void
    {
        if (!extension_loaded('pqcrypto')) {
            $this->markTestSkipped('ext-pqcrypto is not installed');
        }
        $keys = Compat::slhdsa_keygen($hash, $speed);
        $sk = $keys['signingKey'];
        $vk = $keys['verificationKey'];
        $sig = Compat::slhdsa_sign($sk, 'interoperability', $hash, $speed);
        $this->assertSame($vk->bytes(), $sk->getVerificationKey()->bytes());
        // Calling the key object directly always exercises the PHP verifier.
        $this->assertTrue($vk->verify($sig, 'interoperability'));
        $this->assertTrue(Compat::slhdsa_verify($vk, $sig, 'interoperability', $hash, $speed));
        $this->assertFalse(Compat::slhdsa_verify($vk, $sig, 'changed', $hash, $speed));
    }

    public static function invalidInputs(): iterable
    {
        yield 'hash' => [static fn() => new SLHDSA('invalid', 'fast')];
        yield 'speed' => [static fn() => new SLHDSA('shake128', 'invalid')];
        foreach ([0, 63, 65] as $length) {
            yield 'signing key ' . $length => [
                static fn() => SigningKey::fromBytes(str_repeat('s', $length), 'shake128', 'fast')
            ];
        }
        foreach ([0, 31, 33] as $length) {
            yield 'verification key ' . $length => [
                static fn() => VerificationKey::fromBytes(str_repeat('s', $length), 'shake128', 'fast')
            ];
        }
        foreach ([0, 17087, 17089] as $length) {
            yield 'signature ' . $length => [
                static fn() => Signature::fromBytes(str_repeat('s', $length), 'shake128', 'fast')
            ];
        }
        yield 'seed' => [
            static fn() => (new SLHDSA('shake128', 'fast'))->keyFromSeed('')
        ];
        yield 'context' => [static fn() => SigningKey::fromBytes(
            str_repeat('s', 64), 'shake128', 'fast'
        )->sign('', str_repeat('c', 256))];
        yield 'verification context' => [
            static fn() => VerificationKey::fromBytes(
                str_repeat('s', 32), 'shake128', 'fast'
            )->verify(
                Signature::fromBytes(str_repeat('x', 17088), 'shake128', 'fast'),
                '',
                str_repeat('c', 256)
            )
        ];
        yield 'signature parameters' => [
            static fn() => VerificationKey::fromBytes(
                str_repeat('s', 32), 'sha2-128', 'fast'
            )->verify(
                Signature::fromBytes(
                    str_repeat('x', 17088),
                    'shake128',
                    'fast'
                ),
                ''
            )]
        ;
        yield 'compat signing key parameters' => [static fn() => Compat::slhdsa_sign(
            SigningKey::fromBytes(
                str_repeat('s', 64), 'shake128', 'fast'),
            '',
            'sha2-128',
            'fast'
        )];
        yield 'compat verification key parameters' => [static fn() => Compat::slhdsa_verify(
            VerificationKey::fromBytes(
                str_repeat('s', 32), 'shake128','fast'),
            '',
            '',
            'sha2-128',
            'fast'
        )];
        yield 'compat signature parameters' => [static fn() => Compat::slhdsa_verify(
            str_repeat('s', 32),
            Signature::fromBytes(str_repeat('x', 17088), 'shake128', 'fast'),
            '',
            'sha2-128',
            'fast'
        )];
    }

    #[DataProvider('invalidInputs')]
    public function testInvalidInputs(callable $operation): void
    {
        $this->expectException(SLHDSAInternalException::class);
        $operation();
    }
}
