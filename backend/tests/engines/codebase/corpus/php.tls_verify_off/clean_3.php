<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function fetch($req)
{
    return $req['client']->get($req['url'], ['verify' => '/etc/ssl/ca.pem']);
}
