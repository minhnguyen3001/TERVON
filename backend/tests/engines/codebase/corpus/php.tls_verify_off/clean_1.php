<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function fetch($req)
{
    $ch = curl_init($req['url']);
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
    return curl_exec($ch);
}
