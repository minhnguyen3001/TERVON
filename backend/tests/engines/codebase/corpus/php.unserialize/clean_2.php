<?php // SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

function restore($req)
{
    return unserialize($req['state'], ['allowed_classes' => false]);
}
