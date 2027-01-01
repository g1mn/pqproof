<?php
namespace Acme\Wallet;
use Acme\Wallet\Crypto\KeyPair;
$first = KeyPair::random(); $second = new KeyPair($seed);
$third = KeyPair::random();
