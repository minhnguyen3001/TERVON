<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function fetch($req)
{
    $ch = curl_init($req['url']);
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
    return curl_exec($ch);
}
