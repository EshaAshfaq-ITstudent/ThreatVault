const events = {
  PHISHING: ['Phishing activity', 'mail-warning'], PHISH_CLICK: ['Phishing click', 'mail-warning'],
  MALWARE: ['Malware activity', 'bug'], MALWARE_ALERT: ['Malware alert', 'bug'],
  BRUTEFORCE: ['Brute-force login activity', 'key-round'], DDOS: ['Denial-of-service activity', 'network'],
  PORT_SCAN: ['Port scan', 'scan-line'], UNAUTHORIZED_ACCESS: ['Unauthorized access', 'shield-alert'],
  LOGIN_OK: ['Successful login', 'log-in'], LOGIN_FAIL: ['Failed login', 'lock-keyhole'],
  FW_BLOCK: ['Firewall block event', 'shield-alert'], HTTP_REQ: ['HTTP request', 'activity'],
};
const labels = {
  TV_CENTRAL: 'Central Database', TV_KHI: 'Karachi', TV_LHR: 'Lahore', TV_ISB: 'Islamabad',
  KHI: 'Karachi', LHR: 'Lahore', ISB: 'Islamabad', KHI_LINK: 'Karachi Connection',
  LHR_LINK: 'Lahore Connection', ISB_LINK: 'Islamabad Connection', MV_DAILY_ATTACKS: 'Daily Threat Summary',
  LOG_EVENT: 'Security Events', SRC_IP: 'Source IP', IP: 'IP address', SRC_COUNTRY: 'Source country',
  DST_PORT: 'Destination port', SITE_CODE: 'Site', ADMIN: 'Administrator',
  INSERT: 'Record created', UPDATE: 'Record updated', DELETE: 'Record deleted',
  'PKG_SOC.RUN_DETECTION': 'Run Threat Detection',
};
function human(value) {
  if (value == null || value === '') return '—';
  const key = String(value).toUpperCase();
  return labels[key] || events[key]?.[0] || key.toLowerCase().replaceAll('_', ' ').replace(/^./, c => c.toUpperCase());
}
function threat(value) {
  const [label, icon] = events[value] || [human(value), 'activity'];
  return { label, icon };
}
const timestamp = new Intl.DateTimeFormat('en-GB', {
  day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23',
});
const displayTime = value => value instanceof Date ? timestamp.format(value) : value || '—';
module.exports = { human, threat, displayTime };
