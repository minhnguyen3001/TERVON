<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function seal($req)
{
    return sodium_crypto_secretbox($req['data'], $req['nonce'], $req['key']);
}
