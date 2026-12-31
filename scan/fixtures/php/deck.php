<?php
use App\Study\SM2;
$card = Card::findOrFail(decrypt($token)); $note = Crypt::decryptString($card->note);
$days = SM2::nextInterval($card->interval, $grade);
$engine = new SM2Engine();
class ReviewJob implements ShouldBeEncrypted {
    public function handle(SM2 $scheduler) { return $this->card->isEncrypted() ? $this->encrypter?->decrypt($note) : app('encrypter')->decrypt($this->getEncryptionKey(), $note); }
}
