const db = require('./db');
const SIZES = [15, 20, 35, 50];
const text = (value, limit = 120) => typeof value === 'string' ? value.trim().slice(0, limit) : '';
const choice = (value, options, fallback = '') => options.includes(value) ? value : fallback;
const date = value => {
  const input = text(value, 24);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(input)) return '';
  const parsed = new Date(input + 'T00:00:00Z');
  return Number.isFinite(+parsed) && parsed.toISOString().slice(0, 10) === input ? input : '';
};
function pageInfo(query, total) {
  const size = choice(Number(query.size), SIZES, 20);
  const pages = Math.max(1, Math.ceil(total / size));
  const requested = Number(query.page);
  const page = Math.max(1, Math.min(pages, Number.isSafeInteger(requested) ? requested : 1));
  return { total, pages, page, size, sizes: SIZES, offset: (page - 1) * size };
}
async function paginate(sql, order, binds, req) {
  const user = req.session.user.username;
  const count = await db.one(`SELECT COUNT(*) AS total FROM (${sql})`, binds, user);
  const pager = pageInfo(req.query, count.total);
  const rows = await db.query(`SELECT * FROM (${sql}) ${order} OFFSET :page_offset ROWS FETCH NEXT :page_size ROWS ONLY`,
    { ...binds, page_offset: pager.offset, page_size: pager.size }, user);
  return { rows, pager };
}
const url = (base, values) => {
  const query = new URLSearchParams(Object.entries(values).filter(([, v]) => typeof v === 'string' && v || typeof v === 'number'));
  return query.size ? base + '?' + query : base;
};
module.exports = { text, choice, date, pageInfo, paginate, url };
