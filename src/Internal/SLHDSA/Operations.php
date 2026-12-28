<?php
declare(strict_types=1);
namespace ParagonIE\PQCrypto\Internal\SLHDSA;

use HashContext;
use ParagonIE\PQCrypto\Exception\SLHDSAInternalException;
use ParagonIE\PQCrypto\Util;
use ParagonIE\PQCrypto\Internal\Keccak;
use ParagonIE\PQCrypto\Traits\SensitiveDebugInfoTrait;
use ReflectionFunction;
use SensitiveParameter;
use function function_exists;
use function hash_final;
use function hash_update;
use function in_array;
use function openssl_digest;
use function openssl_get_md_methods;
use function pack;
use function sodium_crypto_xof_shake256;
use function strlen;
use function substr;
use function unpack;

/**
 * FIPS 205 algorithms 3 through 20 and the hash suites in section 10.
 *
 * Tree addresses use eight big-endian bytes to preserve all 64 bits of
 * the unsigned 256f tree index.
 *
 * @internal
 */
final class Operations
{
    use SensitiveDebugInfoTrait;

    private bool $isShake;
    private HashContext $sha256Context;
    private HashContext $sha512Context;

    public function __construct(
        private Params $params,
        private string $pkSeed,
        #[SensitiveParameter]
        private string $skSeed = ''
    ) {
        $this->isShake = str_starts_with($params->hash, 'shake');
        if (!$this->isShake) {
            $this->sha256Context = hash_init('sha256');
            hash_update($this->sha256Context, $pkSeed . str_repeat("\x00", 64 - $params->n));
            if ($params->n > 16) {
                $this->sha512Context = hash_init('sha512');
                hash_update($this->sha512Context, $pkSeed . str_repeat("\x00", 128 - $params->n));
            }
        }
    }

    /**
     * @throws SLHDSAInternalException
     */
    public static function prepareMessage(string $message, string $ctx): string
    {
        if (strlen($ctx) > 255) {
            throw new SLHDSAInternalException('SLH-DSA context must be at most 255 bytes');
        }
        return "\x00" . Util::chr(strlen($ctx)) . $ctx . $message;
    }

    /**
     * @return array{0: string, 1: string}
     *
     * @throws SLHDSAInternalException
     */
    public static function keyGenInternal(
        Params $params,
        #[SensitiveParameter] string $seed
    ): array {
        if (strlen($seed) !== 3 * $params->n) {
            throw new SLHDSAInternalException('SLH-DSA seed must be 3 * n bytes');
        }
        $pkSeed = substr($seed, 2 * $params->n);
        $ops = new self($params, $pkSeed, substr($seed, 0, $params->n));
        $root = $ops->xmssNode(
            0,
            intdiv($params->h, $params->d),
            $params->d - 1,
            str_repeat("\x00", 8)
        );
        return [$seed . $root, $pkSeed . $root];
    }

    /**
     * Encode a compressed address for SHA-2 or a full address for SHAKE.
     */
    private function address(
        int $layer,
        string $tree,
        int $type,
        int $keyPair = 0,
        int $height = 0,
        int $index = 0
    ): string {
        // FIPS 205 section 10.2. Encode ADRS_c directly for SHA2.
        return $this->isShake
            ? pack('Nx4a8N4', $layer, $tree, $type, $keyPair, $height, $index)
            : pack('Ca8CN3', $layer, $tree, $type, $keyPair, $height, $index);
    }

    private static function shake(
        #[SensitiveParameter]
        string $input,
        int $length
    ): string {
        // Only cache capabilities, never inputs, outputs or secret state.
        static $sodium, $openssl;
        $sodium ??= function_exists('sodium_crypto_xof_shake256')
            && (new ReflectionFunction('sodium_crypto_xof_shake256'))->getExtensionName() === 'sodium';
        if ($sodium) {
            return sodium_crypto_xof_shake256($length, $input);
        }

        // openssl_digest cannot request an XOF length. Some builds expose
        // SHAKE256 but return no bytes. Check a public test input once.
        if ($length <= 32) {
            $openssl ??= function_exists('openssl_digest')
                && (new ReflectionFunction('openssl_digest'))->getExtensionName() === 'openssl'
                && function_exists('openssl_get_md_methods')
                && in_array('shake256', openssl_get_md_methods(), true)
                && openssl_digest('', 'shake256', true) === Keccak::shake256()->squeeze(32);
            if ($openssl) {
                $digest = openssl_digest($input, 'shake256', true);
                if ($digest !== false && strlen($digest) === 32) {
                    return substr($digest, 0, $length);
                }
            }
        }
        return Keccak::shake256Digest($input, $length);
    }

    /**
     * F, H, T_l and PRF differ only in their input and SHA2 selection.
     */
    private function hash(
        string $address,
        #[SensitiveParameter]
        string $input,
        bool $sha256 = false
    ): string
    {
        if ($this->isShake) {
            return self::shake($this->pkSeed . $address . $input, $this->params->n);
        }
        $context = clone (($sha256 || $this->params->n === 16)
            ? $this->sha256Context
            : $this->sha512Context);
        hash_update($context, $address . $input);
        return substr(
            hash_final($context, true),
            0,
            $this->params->n
        );
    }

    private function prf(string $address): string
    {
        return $this->hash($address, $this->skSeed, true);
    }

    /**
     * @return list<int>
     */
    private static function base2b(string $input, int $bitsPerDigit, int $count): array
    {
        $bits = 0;
        $total = 0;
        $offset = 0;
        $digits = [];
        for ($i = 0; $i < $count; ++$i) {
            while ($bits < $bitsPerDigit) {
                $total = ($total << 8) | Util::ord($input[$offset++]);
                $bits += 8;
            }
            $bits -= $bitsPerDigit;
            $digits[] = ($total >> $bits) & ((1 << $bitsPerDigit) - 1);
            $total &= (1 << $bits) - 1;
        }
        return $digits;
    }

    /**
     * @return list<int>
     */
    private function wotsDigits(
        #[SensitiveParameter]
        string $message
    ): array {
        // All parameter sets use w = 16 and three checksum digits.
        $digits = [];
        $checksum = 0;
        foreach (unpack('C*', $message) as $byte) {
            $high = $byte >> 4;
            $low = $byte & 15;
            $digits[] = $high;
            $digits[] = $low;
            $checksum += 30 - $high - $low;
        }
        $digits[] = $checksum >> 8;
        $digits[] = ($checksum >> 4) & 15;
        $digits[] = $checksum & 15;
        return $digits;
    }

    private function chain(
        #[SensitiveParameter]
        string $node,
        int $start,
        int $steps,
        int $layer,
        #[SensitiveParameter]
        string $tree,
        int $leaf,
        int $chain
    ): string {
        $address = $this->address($layer, $tree, 0, $leaf, $chain);
        $end = $start + $steps;
        $n = $this->params->n;
        // WOTS hash indices are 0..14, so only the last address byte changes.
        if (!$this->isShake) {
            // The WOTS+ chain always uses SHA-256 for SHA-2 parameter sets.
            $seeded = $this->sha256Context;
            for ($j = $start; $j < $end; ++$j) {
                $address[-1] = pack('C', $j);
                $context = clone $seeded;
                hash_update($context, $address . $node);
                $node = substr(hash_final($context, true), 0, $n);
                unset($context);
            }
            return $node;
        }
        $prefix = $this->pkSeed . $address;
        for ($j = $start; $j < $end; ++$j) {
            $prefix[-1] = pack('C', $j);
            $node = self::shake($prefix . $node, $n);
        }
        return $node;
    }

    private function wotsPk(int $layer, string $tree, int $leaf): string
    {
        $nodes = '';
        $chains = 2 * $this->params->n + 3;
        for ($i = 0; $i < $chains; ++$i) {
            $sk = $this->prf($this->address($layer, $tree, 5, $leaf, $i));
            $nodes .= $this->chain($sk, 0, 15, $layer, $tree, $leaf, $i);
        }
        return $this->hash($this->address($layer, $tree, 1, $leaf), $nodes);
    }

    private function wotsSign(string $message, int $layer, string $tree, int $leaf): string
    {
        $signature = '';
        foreach ($this->wotsDigits($message) as $i => $digit) {
            $sk = $this->prf($this->address($layer, $tree, 5, $leaf, $i));
            $signature .= $this->chain($sk, 0, $digit, $layer, $tree, $leaf, $i);
        }
        return $signature;
    }

    private function wotsPkFromSig(string $signature, string $message, int $layer, string $tree, int $leaf): string
    {
        $nodes = '';
        foreach ($this->wotsDigits($message) as $i => $digit) {
            $node = substr($signature, $i * $this->params->n, $this->params->n);
            $nodes .= $this->chain($node, $digit, 15 - $digit, $layer, $tree, $leaf, $i);
        }
        return $this->hash(
            $this->address($layer, $tree, 1, $leaf),
            $nodes
        );
    }

    private function xmssNode(int $index, int $height, int $layer, string $tree): string
    {
        if ($height === 0) {
            return $this->wotsPk($layer, $tree, $index);
        }
        $left = $this->xmssNode(2 * $index, $height - 1, $layer, $tree);
        $right = $this->xmssNode(2 * $index + 1, $height - 1, $layer, $tree);
        return $this->hash(
            $this->address(
                $layer,
                $tree,
                2,
                0,
                $height,
                $index
            ),
            $left . $right
        );
    }

    private function xmssSign(string $message, int $layer, string $tree, int $leaf): string
    {
        $signature = $this->wotsSign($message, $layer, $tree, $leaf);
        $height = intdiv($this->params->h, $this->params->d);
        for ($j = 0; $j < $height; ++$j) {
            $signature .= $this->xmssNode(($leaf >> $j) ^ 1, $j, $layer, $tree);
        }
        return $signature;
    }

    private function xmssPkFromSig(string $signature, string $message, int $layer, string $tree, int $leaf): string
    {
        $wotsLength = (2 * $this->params->n + 3) * $this->params->n;
        $node = $this->wotsPkFromSig(
            substr($signature, 0, $wotsLength),
            $message,
            $layer,
            $tree,
            $leaf
        );
        $height = intdiv($this->params->h, $this->params->d);
        for ($j = 0; $j < $height; ++$j) {
            $auth = substr(
                $signature,
                $wotsLength + $j * $this->params->n,
                $this->params->n
            );
            $input = (($leaf >> $j) & 1) === 0 ? $node . $auth : $auth . $node;
            $node = $this->hash(
                $this->address(
                    $layer,
                    $tree,
                    2,
                    0,
                    $j + 1,
                    $leaf >> ($j + 1)
                ),
                $input
            );
        }
        return $node;
    }

    private function forsNode(int $index, int $height, string $tree, int $leaf): string
    {
        if ($height === 0) {
            $sk = $this->prf($this->address(0, $tree, 6, $leaf, 0, $index));
            return $this->hash(
                $this->address(0, $tree, 3, $leaf, 0, $index),
                $sk,
                true
            );
        }
        $left = $this->forsNode(2 * $index, $height - 1, $tree, $leaf);
        $right = $this->forsNode(2 * $index + 1, $height - 1, $tree, $leaf);
        return $this->hash(
            $this->address(0, $tree, 3, $leaf, $height, $index),
            $left . $right
        );
    }

    private function forsSign(string $message, string $tree, int $leaf): string
    {
        $signature = '';
        $a = $this->params->a;
        foreach (self::base2b($message, $a, $this->params->k) as $i => $index) {
            $signature .= $this->prf(
                $this->address(0, $tree, 6, $leaf, 0, ($i << $a) + $index)
            );
            for ($j = 0; $j < $a; ++$j) {
                $signature .= $this->forsNode(($i << ($a - $j)) + (($index >> $j) ^ 1), $j, $tree, $leaf);
            }
        }
        return $signature;
    }

    private function forsPkFromSig(string $signature, string $message, string $tree, int $leaf): string
    {
        $roots = '';
        $n = $this->params->n;
        $a = $this->params->a;
        foreach (self::base2b($message, $a, $this->params->k) as $i => $index) {
            $offset = $i * ($a + 1) * $n;
            $treeIndex = ($i << $a) + $index;
            $node = $this->hash(
                $this->address(0, $tree, 3, $leaf, 0, $treeIndex),
                substr($signature, $offset, $n),
                true
            );
            for ($j = 0; $j < $a; ++$j) {
                $auth = substr($signature, $offset + ($j + 1) * $n, $n);
                $input = (($index >> $j) & 1) === 0 ? $node . $auth : $auth . $node;
                $treeIndex >>= 1;
                $node = $this->hash($this->address(0, $tree, 3, $leaf, $j + 1, $treeIndex), $input);
            }
            $roots .= $node;
        }
        return $this->hash($this->address(0, $tree, 4, $leaf), $roots);
    }

    /**
     * @return array{0: string, 1: int}
     */
    private static function nextTree(string $tree, int $height): array
    {
        $index = unpack('J', $tree)[1];
        $leaf = $index & ((1 << $height) - 1);
        // PHP right shifts are signed. Mask off the sign extension for
        // 256f, where the initial tree index can have its high bit set.
        $parent = ($index >> $height) & (PHP_INT_MAX >> ($height - 1));
        return [pack('J', $parent), $leaf];
    }

    /**
     * @return array{0: string, 1: string, 2: int}
     */
    private function digest(string $randomizer, string $root, string $message): array
    {
        $p = $this->params;
        $height = intdiv($p->h, $p->d);
        $mdLength = intdiv($p->k * $p->a + 7, 8);
        $treeBits = $p->h - $height;
        $treeLength = intdiv($treeBits + 7, 8);
        $leafLength = intdiv($height + 7, 8);
        $length = $mdLength + $treeLength + $leafLength;
        $input = $randomizer . $this->pkSeed . $root . $message;
        if (str_starts_with($p->hash, 'shake')) {
            $digest = self::shake($input, $length);
        } else {
            $algorithm = $p->n === 16 ? 'sha256' : 'sha512';
            $seed = $randomizer . $this->pkSeed . hash($algorithm, $input, true);
            $digest = '';
            for ($i = 0; strlen($digest) < $length; ++$i) {
                $digest .= hash($algorithm, $seed . pack('N', $i), true);
            }
        }
        $tree = str_pad(
            substr($digest, $mdLength, $treeLength),
            8,
            "\x00",
            STR_PAD_LEFT
        );
        if ($treeBits < 64) {
            $unused = 64 - $treeBits;
            for ($i = 0; $i < intdiv($unused, 8); ++$i) {
                $tree[$i] = "\x00";
            }
            if (($unused & 7) !== 0) {
                $i = intdiv($unused, 8);
                $tree[$i] = Util::chr(Util::ord($tree[$i]) & (255 >> ($unused & 7)));
            }
        }
        $leaf = 0;
        for ($i = 0; $i < $leafLength; ++$i) {
            $leaf = ($leaf << 8) | Util::ord($digest[$mdLength + $treeLength + $i]);
        }
        return [substr($digest, 0, $mdLength), $tree, $leaf & ((1 << $height) - 1)];
    }

    /**
     * Algorithm 19. The message must already include the domain and context.
     * Passing null selects deterministic signing, as in RustCrypto's Signer.
     *
     * @throws SLHDSAInternalException
     */
    public static function signInternal(
        Params $params,
        #[SensitiveParameter]
        string $sk,
        string $message,
        #[SensitiveParameter]
        ?string $optRand = null
    ): string {
        $n = $params->n;
        if (strlen($sk) !== 4 * $n || ($optRand !== null && strlen($optRand) !== $n)) {
            throw new SLHDSAInternalException('Invalid SLH-DSA signing key or randomizer length');
        }
        $pkSeed = substr($sk, 2 * $n, $n);
        $ops = new self($params, $pkSeed, substr($sk, 0, $n));
        $skPrf = substr($sk, $n, $n);
        $input = ($optRand ?? $pkSeed) . $message;
        $randomizer = str_starts_with($params->hash, 'shake')
            ? self::shake($skPrf . $input, $n)
            : substr(
                hash_hmac(
                    $n === 16 ? 'sha256' : 'sha512',
                    $input,
                    $skPrf,
                    true
                ),
                0,
                $n
            );
        [$md, $tree, $leaf] = $ops->digest($randomizer, substr($sk, 3 * $n), $message);
        $forsSig = $ops->forsSign($md, $tree, $leaf);
        $node = $ops->forsPkFromSig($forsSig, $md, $tree, $leaf);
        $signature = $randomizer . $forsSig;
        $height = intdiv($params->h, $params->d);
        for ($layer = 0; $layer < $params->d; ++$layer) {
            $xmssSig = $ops->xmssSign($node, $layer, $tree, $leaf);
            $signature .= $xmssSig;
            if ($layer + 1 < $params->d) {
                $node = $ops->xmssPkFromSig($xmssSig, $node, $layer, $tree, $leaf);
                [$tree, $leaf] = self::nextTree($tree, $height);
            }
        }
        return $signature;
    }

    /**
     * Algorithm 20. The message must already include the domain and context.
     *
     * @throws SLHDSAInternalException
     */
    public static function verifyInternal(
        Params $params,
        string $vk,
        string $signature,
        string $message
    ): bool {
        $n = $params->n;
        if (strlen($vk) !== 2 * $n || strlen($signature) !== $params->signatureLength()) {
            throw new SLHDSAInternalException('Invalid SLH-DSA verification key or signature length');
        }
        $ops = new self($params, substr($vk, 0, $n));
        [$md, $tree, $leaf] = $ops->digest(substr($signature, 0, $n), substr($vk, $n), $message);
        $forsLength = $params->k * ($params->a + 1) * $n;
        $node = $ops->forsPkFromSig(substr($signature, $n, $forsLength), $md, $tree, $leaf);
        $offset = $n + $forsLength;
        $height = intdiv($params->h, $params->d);
        $xmssLength = (2 * $n + 3 + $height) * $n;
        for ($layer = 0; $layer < $params->d; ++$layer) {
            $node = $ops->xmssPkFromSig(
                substr($signature, $offset, $xmssLength),
                $node,
                $layer,
                $tree,
                $leaf
            );
            $offset += $xmssLength;
            [$tree, $leaf] = self::nextTree($tree, $height);
        }
        return hash_equals(substr($vk, $n), $node);
    }
}
