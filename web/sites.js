const db = require('./db');
const SITES = {
  CENTRAL: { code: 'CENTRAL', schema: 'TV_CENTRAL', link: null },
  KHI: { code: 'KHI', schema: 'TV_KHI', link: 'KHI_LINK' },
  LHR: { code: 'LHR', schema: 'TV_LHR', link: 'LHR_LINK' },
  ISB: { code: 'ISB', schema: 'TV_ISB', link: 'ISB_LINK' },
};
const REGIONS = ['KHI', 'LHR', 'ISB'];
async function atSite(site, user, work) {
  if (site === 'CENTRAL') return db.withConn(user, work);
  if (!REGIONS.includes(site)) throw new Error('Invalid regional site.');
  const password = process.env['SITE_PASSWORD_' + site] || process.env.SITE_PASSWORD;
  if (!password || !process.env.DB_CONNECT) throw new Error('Regional database credentials are missing.');
  const conn = await db.oracledb.getConnection({
    user: SITES[site].schema, password, connectString: process.env.DB_CONNECT,
  });
  try {
    conn.clientId = user || 'system';
    return await work(conn);
  } finally { await conn.close(); }
}
async function rows(conn, sql, binds = {}) {
  return db.lowerKeys((await conn.execute(sql, binds)).rows);
}
module.exports = { SITES, REGIONS, atSite, rows };
