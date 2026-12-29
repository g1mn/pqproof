<?php
use Jose\Component\Encryption\Algorithm\KeyEncryption\{
    A256KW,
    // RSAOAEP256 was removed
    Dir,
};
use Jose\Component\Encryption\Algorithm\KeyEncryption\{
    A128KW, // removed; not used
    ECDHESA256KW,
};
$r = random_bytes(32); // not OPENSSL_KEYTYPE_RSA
$o = ['curve_name' => 'P1'];
