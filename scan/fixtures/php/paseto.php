<?php
use ParagonIE\Paseto\Keys\AsymmetricSecretKey;
use ParagonIE\Paseto\Keys\Version1\AsymmetricPublicKey;
use ParagonIE\Paseto\Keys\Version2\AsymmetricSecretKey;
use ParagonIE\Paseto\Keys\Version3\AsymmetricPublicKey;
use ParagonIE\Paseto\Keys\Version4\{SymmetricKey, AsymmetricSecretKey as Secret};
use ParagonIE\Paseto\Keys\Version5\AsymmetricPublicKey;
use ParagonIE\Paseto\Keys\Version6\AsymmetricSecretKey;
use ParagonIE\Paseto\Keys\{AsymmetricPublicKey, AsymmetricSecretKey};
use ParagonIE\Paseto\Keys\Version5\{AsymmetricSecretKey, AsymmetricPublicKey};
use ParagonIE\Paseto\Keys\Version4\{SymmetricKey};
use BitWasp\Bitcoin\Key\Factory\HierarchicalKeyFactory;
use BitWasp\Bitcoin\Key\Factory\ElectrumKeyFactory;
use BitWasp\Bitcoin\Key\Factory\{PrivateKeyFactory, PublicKeyFactory};
use App\Key\Factory\{PrivateKeyFactory, PublicKeyFactory};
$example = 'use BitWasp\Bitcoin\Key\Factory\HierarchicalKeyFactory;';
use ParagonIE\Paseto\Keys\{Version6\AsymmetricPublicKey};
