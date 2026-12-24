<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function generateToken($req)
{
    return md5(uniqid((string) mt_rand(), true));
}
