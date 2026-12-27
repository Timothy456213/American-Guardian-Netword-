export default async function handler(req, res) {
  const { DISCORD_BOT_TOKEN: token, CHANNEL_ID: channel } = process.env;
  if (!token || !channel) return res.status(500).json({ error: 'not configured' });
  const r = await fetch(`https://discord.com/api/v10/channels/${channel}/messages?limit=20`, {
    headers: { Authorization: `Bot ${token}` }
  });
  if (!r.ok) return res.status(502).json({ error: `Discord returned ${r.status}` });
  const messages = await r.json();
  const posts = messages.filter(m => m.type === 0 || m.type === 19).map(m => {
    let text = [m.content, ...m.embeds.flatMap(e => [e.title, e.description])].filter(Boolean).join('\n\n');
    for (const u of m.mentions) text = text.replace(new RegExp(`<@!?${u.id}>`, 'g'), '@' + (u.global_name || u.username));
    text = text.replace(/<@&\d+>/g, '@role').replace(/<#\d+>/g, '#channel').replace(/<a?(:\w+:)\d+>/g, '$1');
    return {
      author: m.author.global_name || m.author.username,
      date: m.timestamp,
      text,
      images: m.attachments.filter(a => a.content_type?.startsWith('image/')).map(a => a.url)
    };
  }).filter(p => p.text || p.images.length);
  res.setHeader('Cache-Control', 's-maxage=60, stale-while-revalidate=60');
  res.status(200).json(posts);
}
