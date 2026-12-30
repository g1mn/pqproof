<?php
use ParagonIE\Halite\Asymmetric\{EncapsKey, DecapsKey};
use ParagonIE\Halite\Asymmetric\{
    EncapsKey as Sealing,
    DecapsKey as Opening,
};
$m = \ParagonIE\Halite\Asymmetric\Crypto::unseal($c, $key);
use ParagonIE\Halite\Asymmetric\{
    EncapsKey,
    SignaturePublicKey,
};
