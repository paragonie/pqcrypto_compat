<?php
declare(strict_types=1);
namespace ParagonIE\PQCrypto\Tests\Internal\MLKem;

use Exception;
use ParagonIE\PQCrypto\Internal\MLKem\{
    Operations,
    RingElement
};
use PHPUnit\Framework\Attributes\{
    CoversClass,
    TestWith
};
use PHPUnit\Framework\TestCase;

#[CoversClass(Operations::class)]
final class OperationsTest extends TestCase
{
    /**
     * @throws Exception
     */
    #[TestWith([2, 3, 10, 4])]
    #[TestWith([3, 2, 10, 4])]
    #[TestWith([4, 2, 11, 5])]
    public function testMatrixOnDemandMatchesExpandedMatrix(int $k, int $eta1, int $du, int $dv): void
    {
        $d = str_repeat("\x01", 32);
        $z = str_repeat("\x02", 32);
        $m = str_repeat("\x03", 32);
        $full = Operations::kemKeyGen($k, $eta1, $d, $z);
        $compact = Operations::kemKeyGen($k, $eta1, $d, $z, retainMatrix: false);
        $this->assertCount($k * $k, $full['a']);
        $this->assertSame([], $compact['a']);
        $this->assertSame($full['encapsulationKeyBytes'], $compact['encapsulationKeyBytes']);

        $ek = $full['encapsulationKeyBytes'];
        $expanded = Operations::parseEncapsulationKey($k, $ek);
        $onDemand = Operations::parseEncapsulationKey($k, $ek, expandMatrix: false);
        $this->assertCount($k * $k, $expanded['a']);
        $this->assertSame([], $onDemand['a']);
        $this->assertSame(
            Operations::kemEncaps($k, $eta1, $du, $dv, $expanded, $m),
            Operations::kemEncaps($k, $eta1, $du, $dv, $onDemand, $m)
        );
    }

    public function testSampleNTTRefillsAfterThreeBlocks(): void
    {
        // The first 504 SHAKE128 bytes yield only 254 accepted coefficients.
        $a = Operations::sampleNTT(str_repeat("\x0d", 32), 0, 0);
        $this->assertSame([787, 571, 137], [$a[253], $a[254], $a[255]]);
    }

    /**
     * @throws Exception
     */
    public function testTwelveBitPacking(): void
    {
        $encoded = str_repeat("\xbc\xea\xcd", 128);
        $f = Operations::polyByteDecode($encoded);
        $this->assertSame(0xabc, $f[0]);
        $this->assertSame(0xcde, $f[1]);
        $this->assertSame($encoded, Operations::polyByteEncode($f));
    }

    /**
     * @throws Exception
     */
    #[TestWith([1,  '78',                     [0, 0,   0,   1665, 1665, 1665, 1665, 0]])]
    #[TestWith([4,  '005488fc',               [0, 0,   832, 1040, 1665, 1665, 2497, 3121]])]
    #[TestWith([5,  '20a00523ee',             [0, 104, 832, 1144, 1665, 1769, 2497, 3017]])]
    #[TestWith([10, '0068009054007208b0eb',   [0, 85,  832, 1099, 1665, 1756, 2497, 3062]])]
    #[TestWith([11, '009801804a05c01b0298eb', [0, 83,  832, 1100, 1665, 1754, 2497, 3062]])]
    public function testRingPacking(int $width, string $hex, array $decoded): void
    {
        // Eight coefficients fill exactly $width bytes, including split bytes.
        $input = [0, 83, 832, 1100, 1664, 1754, 2496, 3063];
        $f = RingElement::zero();
        for ($i = 0; $i < 256; ++$i) {
            $f[$i] = $input[$i & 7];
        }
        $encoded = str_repeat(hex2bin($hex), 32);
        $this->assertSame($encoded, Operations::ringCompressAndEncode($f, $width));
        $actual = Operations::ringDecodeAndDecompress($encoded, $width);
        for ($i = 0; $i < 256; ++$i) {
            $this->assertSame($decoded[$i & 7], $actual[$i]);
        }
    }
}
