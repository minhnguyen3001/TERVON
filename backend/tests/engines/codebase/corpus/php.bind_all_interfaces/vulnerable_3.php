<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function serve($req)
{
    return stream_socket_server('udp://[::]:5353', $no, $err, STREAM_SERVER_BIND);
}
