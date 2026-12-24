<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function seal($req)
{
    return mcrypt_encrypt(MCRYPT_BLOWFISH, $req['key'], $req['data'], MCRYPT_MODE_CBC, $req['iv']);
}
