import { json, readJson, writeJson, REDIRECT_URI, SITE_URL } from './_lib.js';

function cookies(header = '') {
  return Object.fromEntries(header.split(';').map(part => {
    const i = part.indexOf('=');
    return i < 0 ? ['', ''] : [part.slice(0, i).trim(), decodeURIComponent(part.slice(i + 1).trim())];
  }).filter(pair => pair[0]));
}

export default async function handler(req, res) {
  if (req.method !== 'GET') return json(res, 405, { error: 'Metodo non consentito.' });
  const url = new URL(req.url, SITE_URL);
  const code = url.searchParams.get('code');
  const state = url.searchParams.get('state');
  const jar = cookies(req.headers.cookie || '');
  if (!code || !state || !jar.canva_oauth_state || state !== jar.canva_oauth_state) {
    res.setHeader('Set-Cookie', 'canva_oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/api; Max-Age=0');
    return json(res, 400, { error: 'Autorizzazione Canva non valida o scaduta. Riprova dalla pagina amministratore.' });
  }

  try {
    const pending = await readJson('private/oauth/state-' + state + '.json');
    if (!pending?.verifier || Date.now() - pending.created_at > 10 * 60 * 1000) throw new Error('Richiesta di collegamento scaduta.');
    const basic = Buffer.from(process.env.CANVA_CLIENT_ID + ':' + process.env.CANVA_CLIENT_SECRET).toString('base64');
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: pending.verifier,
    });
    const response = await fetch('https://api.canva.com/rest/v1/oauth/token', {
      method: 'POST',
      headers: { Authorization: 'Basic ' + basic, 'Content-Type': 'application/x-www-form-urlencoded' },
      body,
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error_description || data.error || 'Canva ha rifiutato il collegamento.');
    await writeJson('private/config/canva-token.json', {
      access_token: data.access_token,
      refresh_token: data.refresh_token,
      expires_at: Date.now() + Number(data.expires_in || 14400) * 1000,
      token_type: data.token_type || 'Bearer',
    });
    res.setHeader('Set-Cookie', 'canva_oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/api; Max-Age=0');
    res.setHeader('Location', SITE_URL + '/admin.html?connected=1');
    res.statusCode = 302;
    return res.end();
  } catch (error) {
    res.setHeader('Set-Cookie', 'canva_oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/api; Max-Age=0');
    return json(res, 500, { error: error.message || 'Errore durante il collegamento Canva.' });
  }
}
