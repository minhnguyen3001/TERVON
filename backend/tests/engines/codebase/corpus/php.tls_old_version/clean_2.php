<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function fetch($req)
{
    $ch = curl_init($req['url']);
    return curl_exec($ch);
}
