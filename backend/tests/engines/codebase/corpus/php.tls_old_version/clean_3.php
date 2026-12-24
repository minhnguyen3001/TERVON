<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function connect($req)
{
    $ctx = stream_context_create(['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT]]);
    return stream_socket_client($req['addr'], $no, $err, 5, STREAM_CLIENT_CONNECT, $ctx);
}
