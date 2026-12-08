<?php
declare(strict_types=1);
namespace ParagonIE\PQCrypto\Tests;

use ParagonIE\PQCrypto\Exception\{
    MLKemInternalException,
    PQCryptoCompatException
};
use ParagonIE\PQCrypto\XWing;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SodiumException;

#[CoversClass(XWing::class)]
final class XWingTest extends TestCase
{
    /**
     * @throws MLKemInternalException
     * @throws PQCryptoCompatException
     * @throws SodiumException
     */
    public function testDeterministicEncapsulationAndImplicitRejection(): void
    {
        [$secret, $public] = XWing::generateKeypairFromSeed(str_repeat("\x42", 32));
        $enc = XWing::encapsulateDerandomized($public->bytes(), str_repeat("\x24", 64));
        $this->assertSame(
            '5f909d39e1533d1e29a757d18c5987ef562fd811b182518ef8027227c473a8f4',
            hash('sha256', $public->bytes() . $enc['ciphertext'] . $enc['sharedKey'])
        );
        $this->assertSame($enc['sharedKey'], XWing::decapsulate($secret, $enc['ciphertext']));
        $this->assertSame($enc['sharedKey'], $secret->decapsulate($enc['ciphertext']));

        foreach ([
            0 => 'd2cd220fea6a10a4193d1643f5ad040127fd23c16284267db67b1d4361c8663b',
            543 => '39e95cef948fcfc8d2d7e1d2029de96b5cfe3db3f2118adee792ba85e7d4b91b',
            1087 => '3f1fa29161f48b49f461434a19344f8af7463eaeb4d7914dab3dbb2ef8ffb4ee',
        ] as $offset => $expected) {
            $ciphertext = $enc['ciphertext'];
            $ciphertext[$offset] = chr(ord($ciphertext[$offset]) ^ 1);
            $rejected = XWing::decapsulate($secret, $ciphertext);
            $this->assertNotSame($enc['sharedKey'], $rejected);
            $this->assertSame($expected, bin2hex($rejected));
        }
    }
}
