<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function store($req)
{
    return sha1($req['salt'] . $req['pass']);
}
