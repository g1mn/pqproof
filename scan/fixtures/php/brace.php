<?php
function pair(\ParagonIE\Halite\Asymmetric\DecapsKey $k): \ParagonIE\Halite\Asymmetric\SignaturePublicKey{ return $k->pair(); }
function other(\ParagonIE\Halite\Asymmetric\SignaturePublicKey $k): \ParagonIE\Halite\Asymmetric\EncryptionPublicKey{ return $k->pair(); }
function pk(): \ParagonIE\Halite\Asymmetric\SignaturePublicKey{return $this->pk;}
function dk(): \ParagonIE\Halite\Asymmetric\DecapsKey{return $this->dk;}
use ParagonIE\Halite\Asymmetric\{ SignaturePublicKey, DecapsKey };
