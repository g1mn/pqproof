<?php
namespace Acme\Wallet;

use Acme\Wallet\Crypto\{CipherBox, KeyPair as Pair};

// KeyPair::random() in a comment
$name = Pair::class;
$text = "Pair::random()";
$pair = Pair::random();
$tx->sign($pair);
$again = new Pair($seed);
