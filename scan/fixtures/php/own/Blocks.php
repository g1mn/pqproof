<?php
namespace One {
    use Acme\Wallet\Crypto\{KeyEmpty, KeyPair as P, SignBox};
    $a = ['k'=>new P($seed), 's'=>new SignBox($pem)];
    $b = new
        SignBox($pem);
    $c = new KeyEmpty();
}
namespace Two {
    use Other\KeyPair as P;
    $d = P::random();
}
namespace {
    $e = new KeyPair($seed);
}
