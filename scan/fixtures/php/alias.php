<?php
use phpseclib3\Crypt\{
    AES,
    DH as Exchange,
};
use phpseclib3\Crypt\{EC, RSA};
$k = Exchange::createKey($p);
$s = exchange::computeSecret($k, $peer);
$t = Token::createKey($p);
use phpseclib3\Crypt\{
    AES,
    Hash,
};
