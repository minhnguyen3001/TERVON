// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

fn free_buf(p: *mut libc::c_void) {
    unsafe {
        libc::free(p);
    }
}
