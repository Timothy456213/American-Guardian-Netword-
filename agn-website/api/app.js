import crypto from 'node:crypto';
const E = process.env;
const STAFF_ROLES = ['1586739311045386401', '1586810996675313791', E.STAFF_ROLE_ID];
const sign = v => crypto.createHmac('sha256', E.SESSION_SECRET).update(v).digest('base64url');
const cookie = (req, n) => (req.headers.cookie || '').split('; ').find(c => c.startsWith(n + '='))?.slice(n.length + 1);
const set = (n, v, age) => `${n}=${v}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${age}`;
const discord = (path, opt = {}) => fetch('https://discord.com/api/v10' + path, {
  ...opt, headers: { Authorization: `Bot ${E.DISCORD_BOT_TOKEN}`, 'Content-Type': 'application/json' }
});
async function staff(req) {
  const [data, sig] = (cookie(req, 'agn') || '').split('.');
  if (!data || sig !== sign(data)) return null;
  const user = JSON.parse(Buffer.from(data, 'base64url'));
  if (user.exp < Date.now()) return null;
  const r = await discord(`/guilds/${E.GUILD_ID}/members/${user.id}`);
  return r.ok && (await r.json()).roles.some(id => STAFF_ROLES.includes(id)) ? user : null;
}
async function read(channel) {
  const r = await discord(`/channels/${channel}/messages?limit=100`);
  if (!r.ok) throw new Error('Discord ' + r.status);
  return r.json();
}
const post = (channel, content) => discord(`/channels/${channel}/messages`, {
  method: 'POST', body: JSON.stringify({ content, allowed_mentions: { parse: [] } })
});

const log = (user, text) => E.LOG_CHANNEL_ID && post(E.LOG_CHANNEL_ID, `${user.name}: ${text}`);

export default async function handler(req, res) {
  const a = req.query.a;
  if (!E.SESSION_SECRET) return res.status(500).json({ error: 'not configured' });
  const redirect = E.SITE_URL + '/callback';
  try {
    if (a === 'login') {
      const state = crypto.randomUUID();
      res.setHeader('Set-Cookie', set('state', state, 600));
      return res.redirect('https://discord.com/oauth2/authorize?' + new URLSearchParams({
        client_id: E.CLIENT_ID, redirect_uri: redirect, response_type: 'code', scope: 'identify', state
      }));
    }
    if (a === 'callback') {
      if (!req.query.state || req.query.state !== cookie(req, 'state')) return res.status(400).send('Login expired, try again.');
      const t = await (await fetch('https://discord.com/api/v10/oauth2/token', { method: 'POST', body: new URLSearchParams({
        client_id: E.CLIENT_ID, client_secret: E.CLIENT_SECRET, grant_type: 'authorization_code', code: req.query.code, redirect_uri: redirect
      }) })).json();
      const u = await (await fetch('https://discord.com/api/v10/users/@me', { headers: { Authorization: `Bearer ${t.access_token}` } })).json();
      if (!u.id) return res.status(401).send('Discord login failed.');
      const data = Buffer.from(JSON.stringify({ id: u.id, name: u.username, exp: Date.now() + 36e5 })).toString('base64url');
      res.setHeader('Set-Cookie', set('agn', `${data}.${sign(data)}`, 3600));
      return res.redirect('/#staff');
    }
    if (a === 'status' && req.method === 'GET') {
      const [m] = await read(E.STATUS_CHANNEL_ID);
      return res.json({ status: m?.content || 'In development' });
    }
    const user = await staff(req);
    if (a === 'me') return res.json({ staff: !!user, name: user?.name });
    if (a === 'bans' && req.method === 'GET') {
      if (!user && E.BANLIST_PUBLIC !== 'true') return res.status(403).json({ error: 'staff only' });
      const list = (await read(E.BANLIST_CHANNEL_ID)).flatMap(m => {
        try { return [{ ...JSON.parse(m.content), entry: m.id }]; } catch { return []; }
      });
      return res.json({ list, staff: !!user });
    }
    if (!user) return res.status(403).json({ error: 'staff only' });
    if (a === 'log') {
      if (!E.LOG_CHANNEL_ID) return res.json([]);
      return res.json((await read(E.LOG_CHANNEL_ID)).map(m => ({ text: m.content, date: m.timestamp })));
    }
    const b = req.body || {};
    let r;
    if (a === 'announce' && req.method === 'POST' && typeof b.text === 'string' && b.text.trim() && b.text.length <= 2000) {
      r = await post(E.CHANNEL_ID, b.text.trim());
      if (r.ok) await log(user, 'posted an announcement');
      return res.status(r.ok ? 200 : 502).json({ ok: r.ok });
    }
    if (a === 'status' && req.method === 'POST' && ['In development', 'Online', 'Maintenance', 'Offline'].includes(b.status)) {
      r = await post(E.STATUS_CHANNEL_ID, b.status);
    } else if (a === 'bans' && req.method === 'POST' && /^\d{17,20}$/.test(b.id) && b.username && b.reason
        && (!b.evidence || /^https:\/\/\S{1,490}$/.test(b.evidence)) && (!b.entry || /^\d{17,20}$/.test(b.entry))) {
      const path = `/channels/${E.BANLIST_CHANNEL_ID}/messages/${b.entry}`;
      const old = b.entry ? JSON.parse((await (await discord(path)).json()).content) : null;
      const content = JSON.stringify({
        id: b.id, username: String(b.username).slice(0, 40), reason: String(b.reason).slice(0, 500),
        evidence: b.evidence || '', by: old?.by || user.name
      });
      r = b.entry ? await discord(path, { method: 'PATCH', body: JSON.stringify({ content, allowed_mentions: { parse: [] } }) })
        : await post(E.BANLIST_CHANNEL_ID, content);
    } else if (a === 'bans' && req.method === 'DELETE' && /^\d{17,20}$/.test(req.query.entry)) {
      const path = `/channels/${E.BANLIST_CHANNEL_ID}/messages/${req.query.entry}`;
      const old = JSON.parse((await (await discord(path)).json()).content);
      r = await discord(path, { method: 'DELETE' });
      if (r.ok) await log(user, `removed ${old.username} (${old.id})`);
    } else return res.status(400).json({ error: 'bad request' });
    if (r.ok && req.method === 'POST') await log(user, a === 'status' ? `set status to ${b.status}` : `${b.entry ? 'edited' : 'added'} ${b.username} (${b.id})`);
    return res.status(r.ok ? 200 : 502).json({ ok: r.ok });
  } catch (err) {
    return res.status(502).json({ error: err.message });
  }
}
