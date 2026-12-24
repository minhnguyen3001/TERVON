<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function seal($req)
{
    return openssl_encrypt($req['data'], 'des-ede3-cbc', $req['key'], 0, $req['iv']);
}
