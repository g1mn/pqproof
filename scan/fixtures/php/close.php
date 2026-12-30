<?php use phpseclib3\Crypt\DH ?>
<p>use App\Shop as Shop;</p>
<?php $k = DH::createKey($params); ?>
<?php use phpseclib3\Crypt\EC as Curve // the tag ends the comment too ?>
<p><?= $title ?></p>
<?php $c = Curve::createKey($name) ?>
<?php $s = Shop::createKey(2048) ?>
