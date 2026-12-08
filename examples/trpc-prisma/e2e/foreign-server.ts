// A page on another origin that posts to the app the way a plain HTML form
// can: no custom header, a simple content type, the browser's cookies along
// for the ride (the two origins are the same site, so even SameSite=Lax
// cookies go). The suite opens it in a signed-in browser.
import { createServer } from 'node:http';

const foreign = new URL(process.env['FOREIGN_ORIGIN'] ?? 'http://localhost:3201');
const app = process.env['APP_ORIGIN'] ?? 'http://localhost:3200';

const escape = (value: string): string =>
  value.replace(/[&<>"']/gu, (char) => `&#${char.charCodeAt(0)};`);

createServer((request, response) => {
  const url = new URL(request.url ?? '/', foreign);

  if (url.pathname === '/health') {
    response.writeHead(200, { 'content-type': 'text/plain' }).end('ok');

    return;
  }

  const procedure = url.searchParams.get('procedure') ?? 'logout';
  const enctype = url.searchParams.get('enctype') ?? 'text/plain';

  // A text/plain form whose one field reads as JSON: name `{"a":"`, value `"}`.
  response.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(`<!doctype html>
<form id="forged" method="post" enctype="${escape(enctype)}" action="${escape(new URL(`/trpc/${procedure}`, app).href)}">
  <input type="hidden" name='{"a":"' value='"}'>
  <button type="submit">Win a prize</button>
</form>`);
}).listen(Number(foreign.port), 'localhost');
