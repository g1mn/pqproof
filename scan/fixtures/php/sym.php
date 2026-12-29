<?php
use phpseclib3\Crypt\{AES, Hash};
use phpseclib3\Crypt\{ChaCha20, Random as Rnd};
use phpseclib3\Crypt\{AES, PublicKeyLoader};
throw new RuntimeException('openssl_pkey_new() failed');
throw new RuntimeException('openssl_pkey_new() failed. Check openssl.cnf');
throw new RuntimeException('sodium_crypto_box_open() failed');
$k = openssl_pkey_new(['config' => $cnf] + $options);
