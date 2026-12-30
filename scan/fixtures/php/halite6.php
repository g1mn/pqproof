<?php
use ParagonIE\Halite\Asymmetric\EncapsKey;
use ParagonIE\Halite\Asymmetric\{EncapsKey as Sealing, DecapsKey};
use ParagonIE\Halite\Asymmetric\{EncapsKey as Seal, Crypto};
$kem = KeyFactory::generateEncapsulationKeyPair();
$sig = KeyFactory::generateSignatureKeyPair();
$c = \ParagonIE\Halite\Asymmetric\Crypto::seal($m, $kem->getPublicKey());
if (!\ParagonIE\Halite\Asymmetric\Crypto::verify($m, $sig->getPublicKey(), $s)) {
}
function open(\ParagonIE\Halite\Asymmetric\DecapsKey $encryptionKey) {
}
use ParagonIE\Halite\Asymmetric\{SignaturePublicKey, SignatureSecretKey};
use ParagonIE\Halite\Asymmetric\{
    DecapsKey,
    SignaturePublicKey as Verifying,
};
use ParagonIE\Halite\Asymmetric\{EncryptionPublicKey, EncryptionSecretKey as Secret};
use ParagonIE\Halite\Asymmetric\{SignatureSecretKey as Signing, EncryptionPublicKey as Sealing};
