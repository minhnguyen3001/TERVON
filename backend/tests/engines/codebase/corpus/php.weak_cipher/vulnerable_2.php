<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function seal($req)
{
    return openssl_encrypt($req['data'], 'aes-256-ecb', $req['key']);
}
