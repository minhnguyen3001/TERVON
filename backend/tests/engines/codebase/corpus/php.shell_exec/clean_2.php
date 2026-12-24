<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function list_dir($req)
{
    $p = proc_open(['ls', '-l', $req['dir']], [1 => ['pipe', 'w']], $pipes);
    return stream_get_contents($pipes[1]);
}
