<?php
use ParagonIE\Halite\Asymmetric\EncapsKey;
use ParagonIE\Halite\Asymmetric\Crypto;
use ParagonIE\Halite\KeyFactory;
$kem = KeyFactory::generateEncapsulationKeyPair();
$sig = KeyFactory::generateSignatureKeyPair();
$c = \ParagonIE\Halite\Asymmetric\Crypto::seal($m, $kem->getPublicKey());
$s = \ParagonIE\Halite\Asymmetric\Crypto::sign($m, $sig->getSecretKey());
