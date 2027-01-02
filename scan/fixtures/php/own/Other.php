<?php
namespace Shop;
use Acme\Wallet\Crypto\CipherBox;
use Acme\Wallet\Crypto\PlainBox;
function pair(\Acme\Wallet\Crypto\KeyPair $p) { return $p; }
$a = KeyPair::random();
$b = new \Shop\KeyPair();
$c = new CipherBox($k);
$d = new PlainBox($k);
$e = new \Acme\Wallet\Crypto\PaymentService();
$f = $pairs->KeyPair::random;
