// A page on another origin that posts a Server Action to the app the way a
// plain HTML form does (Next.js's no-JavaScript action path: a multipart
// POST carrying `$ACTION_ID_<id>`). The suite opens it in a signed-in
// browser: the attack in A124.
import { createServer } from 'node:http';

const foreign = new URL(process.env['FOREIGN_ORIGIN'] ?? 'http://localhost:3301');
const app = process.env['APP_ORIGIN'] ?? 'http://localhost:3300';

const escape = (value: string): string =>
  value.replace(/[&<>"']/gu, (char) => `&#${char.charCodeAt(0)};`);

createServer((request, response) => {
  const url = new URL(request.url ?? '/', foreign);

  if (url.pathname === '/health') {
    response.writeHead(200, { 'content-type': 'text/plain' }).end('ok');

    return;
  }

  const action = url.searchParams.get('action') ?? '';
  const path = url.searchParams.get('path') ?? '/';
  const field = url.searchParams.get('field') ?? 'csrf_token';
  const token = url.searchParams.get('token') ?? '';

  response.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(`<!doctype html>
<form id="forged" method="post" enctype="multipart/form-data" action="${escape(new URL(path, app).href)}">
  <input type="hidden" name="$ACTION_ID_${escape(action)}" value="">
  <input type="hidden" name="${escape(field)}" value="${escape(token)}">
  <button type="submit">Win a prize</button>
</form>`);
}).listen(Number(foreign.port), 'localhost');
