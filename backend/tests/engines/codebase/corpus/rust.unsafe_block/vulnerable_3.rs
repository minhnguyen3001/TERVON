// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

fn read_at(p: *const u32, i: usize) -> u32 {
    let v = unsafe { p.add(i).read() };
    v
}
