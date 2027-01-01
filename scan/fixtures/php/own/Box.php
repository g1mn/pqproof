<?php
namespace Acme\Wallet\Crypto;

class CipherBox
{
    public function open(string $c): string { return openssl_decrypt($c, 'aes-256-gcm', $this->k); }
}
class PlainBox { public function seal($m) { return sodium_crypto_box_seal($m, $this->k); } }
