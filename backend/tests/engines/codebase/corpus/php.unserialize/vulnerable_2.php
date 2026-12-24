<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function restore($req)
{
    return unserialize(base64_decode($req['state']));
}
