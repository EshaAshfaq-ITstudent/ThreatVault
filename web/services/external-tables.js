const db = require('../db');
const { atSite, rows } = require('../sites');
const { pageInfo } = require('../query');

const countSql = 'SELECT COUNT(*) AS total FROM log_event_ext';
const previewSql = `SELECT event_time, src_ip, src_country, dst_port, event_type, action
FROM log_event_ext
ORDER BY event_time DESC, src_ip, event_type, asset_id, src_country, dst_port, action
OFFSET :page_offset ROWS FETCH NEXT :page_size ROWS ONLY`;

async function inspect(conn) {
  const [table] = await rows(conn, `SELECT type_name, default_directory_name
    FROM user_external_tables WHERE table_name = 'LOG_EVENT_EXT'`);
  const locations = table ? await rows(conn, `SELECT l.location AS filename,
    l.directory_name, d.directory_path FROM user_external_locations l
    LEFT JOIN all_directories d ON d.directory_name = l.directory_name
    WHERE l.table_name = 'LOG_EVENT_EXT' ORDER BY l.location`) : [];
  return { table, locations };
}

async function preview(site, user, query) {
  const result = { status: 'Unavailable', locations: [], columns: [], definition: '', rows: [], pager: null, total: null };
  try {
    await atSite(site, user, async conn => {
      const { table, locations } = await inspect(conn);
      result.locations = locations;
      if (!table) {
        result.error = 'No Security Events external table is configured at this site.';
        return;
      }
      result.columns = await rows(conn, `SELECT column_name, data_type, char_length, char_used,
        data_precision, data_scale FROM user_tab_columns
        WHERE table_name = 'LOG_EVENT_EXT' ORDER BY column_id`);
      [{ ddl: result.definition }] = await rows(conn, "SELECT DBMS_METADATA.GET_DDL('TABLE', 'LOG_EVENT_EXT') AS ddl FROM dual");
      [{ total: result.total }] = await rows(conn, countSql);
      const pager = pageInfo(query, result.total);
      result.rows = await rows(conn, previewSql, { page_offset: pager.offset, page_size: pager.size });
      result.pager = pager;
      result.status = 'Available';
    });
  } catch (error) {
    const message = String(error.message);
    if (/KUP-04040/.test(message)) result.error = 'Oracle could not find the source CSV in the configured directory.';
    else if (/KUP-|ORA-29913|ORA-29400/.test(message)) result.error = 'Oracle could not read the source CSV. Check directory access and CSV formatting.';
    else result.error = 'The external table preview could not be retrieved. Check the regional database connection and table configuration.';
    console.error('External table preview:', site, db.cleanError(error));
  }
  result.sql = result.definition
    ? result.definition.trim() + ';\n\n' + countSql + ';\n\n' + previewSql + ';'
    : '';
  return result;
}

module.exports = { inspect, preview, countSql, previewSql };
