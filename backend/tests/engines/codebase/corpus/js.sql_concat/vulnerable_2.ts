// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
export async function orders(pool: any, user: string) {
  return pool.query(`SELECT * FROM orders WHERE owner = '${user}'`);
}
