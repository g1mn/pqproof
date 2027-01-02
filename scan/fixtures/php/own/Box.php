<?php
namespace Acme\Wallet\Crypto;

class CipherBox
{
    public function open(string $c): string { return openssl_decrypt($c, 'aes-256-gcm', $this->k); }
}
class PlainBox { public function seal($m) { return sodium_crypto_box_seal($m, $this->k); } }
// Names without a hint of a key stay out: a payment service calls openssl_sign() and its callers sell things.
class PaymentService { public function pay($m) { openssl_sign($m, $s, $this->pem, OPENSSL_ALGO_SHA256); return $s; } }
