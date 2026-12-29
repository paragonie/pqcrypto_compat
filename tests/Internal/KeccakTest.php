<?php
declare(strict_types=1);
namespace ParagonIE\PQCrypto\Tests\Internal;

use ParagonIE\PQCrypto\Internal\Keccak;
use PHPUnit\Framework\Attributes\{
    CoversClass,
    DataProvider,
    TestWith
};
use PHPUnit\Framework\TestCase;

#[CoversClass(Keccak::class)]
final class KeccakTest extends TestCase
{
    #[TestWith(['shake128'])]
    #[TestWith(['shake256'])]
    public function testCloneKeepsIndependentState(string $factory): void
    {
        $prefix = str_repeat('x', 200);
        $left = Keccak::$factory()->absorb($prefix);
        $right = clone $left;
        $left->absorb('a');
        $right->absorb('b');
        $this->assertSame(Keccak::$factory()->absorb($prefix . 'a')->squeeze(40), $left->squeeze(40));
        $this->assertSame(Keccak::$factory()->absorb($prefix . 'b')->squeeze(40), $right->squeeze(40));

        $copy = clone $left;
        $this->assertSame($left->squeeze(200), $copy->squeeze(200));
    }

    #[TestWith([0])]
    #[TestWith([64])]
    #[TestWith([80])]
    #[TestWith([96])]
    #[TestWith([128])]
    #[TestWith([135])]
    #[TestWith([136])]
    #[TestWith([137])]
    #[TestWith([272])]
    public function testShake256DigestMatchesStreamingAtBlockBoundaries(int $size): void
    {
        $input = substr(str_repeat("\xff\x00\x80\x01", 68), 0, $size);
        $expected = Keccak::shake256()->absorb($input)->squeeze(137);
        foreach ([0, 1, 16, 24, 32, 33, 49, 137] as $length) {
            $this->assertSame(
                substr($expected, 0, $length),
                Keccak::shake256Digest($input, $length),
                "SHAKE256 with $size input bytes and $length output bytes"
            );
        }
    }

    public static function shakeVectors(): array
    {
        return [
            ['shake128', 168, 0, 'f0c087ef9a27f3fa72ce5a065fa44d64b21d7e7731f715e73c813f3a0f3bdd4f'],
            ['shake128', 168, 167, 'e0923a8a06d1ed26da6a13aa188fd4b34e586049e2b3e87648fcefd15abb5e7d'],
            ['shake128', 168, 168, '3c6bb1757dfdcb2d978c9743ef97aabd9490e24598c5685d307d505c1e56e2e5'],
            ['shake128', 168, 169, '80901fe3adc05a90e387293534242cac8f5822c9969e8515ec5b20aa07b8b9f4'],
            ['shake128', 168, 8192, 'a8097b47cd10c4c12531319a2967241d164c13cb33bf40d284e8c2f85f1758dd'],
            ['shake256', 136, 0, '5a1b15e0546652d3b8d8467740fe2463bac6f507b87ab36e9a1bd6d78d558d94'],
            ['shake256', 136, 135, '22e28fba17794ae8742c9c40454eb454352aa8d61b20797dd00f8ff9176abeb8'],
            ['shake256', 136, 136, '450df726e8d8050db8956bcb7b10425b163f4e5e271ffcaed00f332194756a87'],
            ['shake256', 136, 137, 'b487bb8697acea4e178f0591770ec039c98673df07ebfaa023aeb0c53e0a512b'],
            ['shake256', 136, 8192, 'de6e4dd2536f38c9be409a9105c84998083d209bc92cd5945ceede82898c8ee0'],
        ];
    }

    #[DataProvider('shakeVectors')]
    public function testIncrementalInputAndOutput(
        string $factory,
        int $rate,
        int $length,
        string $expectedDigest
    ): void {
        $message = str_repeat('a', $length);
        $expected = Keccak::$factory()->absorb($message)->squeeze(3 * $rate + 1);
        $this->assertSame($expectedDigest, hash('sha256', $expected));

        foreach ([7, $rate, $rate + 1] as $chunkSize) {
            $state = Keccak::$factory();
            for ($offset = 0; $offset < $length; $offset += $chunkSize) {
                $state->absorb(substr($message, $offset, $chunkSize));
                $state->absorb('');
            }
            $actual = '';
            foreach ([0, 1, $rate - 1, 0, $rate, 1, $rate - 1, 0, 1] as $take) {
                $actual .= $state->squeeze($take);
            }
            $this->assertSame($expected, $actual);
        }
    }
}
