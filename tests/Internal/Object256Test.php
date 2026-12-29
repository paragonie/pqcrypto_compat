<?php
declare(strict_types=1);
namespace ParagonIE\PQCrypto\Tests\Internal;

use ParagonIE\PQCrypto\Internal\MLDSA\{Ntt, Ring};
use ParagonIE\PQCrypto\Internal\MLKem\{NttElement, RingElement};
use ParagonIE\PQCrypto\Internal\Object256;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(Object256::class)]
final class Object256Test extends TestCase
{
    public function testCoefficientOrderAndIndependence(): void
    {
        foreach ([Ntt::class, Ring::class, NttElement::class, RingElement::class] as $class) {
            $coefficients = range(255, 0);
            $poly = new $class(...$coefficients);
            $copy = $poly->toArray();
            $this->assertSame($coefficients, $copy);
            $copy[0] = 1;
            $poly->c255 = 256;
            $coefficients[255] = 256;
            $this->assertSame($coefficients, $poly->toArray());
            $this->assertSame(0, $copy[255]);
        }
    }
}
