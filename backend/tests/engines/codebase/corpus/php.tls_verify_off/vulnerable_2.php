<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function fetch($req)
{
    $ctx = stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]]);
    return file_get_contents($req['url'], false, $ctx);
}
