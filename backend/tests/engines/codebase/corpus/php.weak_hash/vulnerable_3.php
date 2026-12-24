<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function check($req)
{
    return hash('md5', $req['user']->passwd) === $req['hash'];
}
