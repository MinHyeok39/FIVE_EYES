async function failure(r) {
  const b = await r.json().catch(() => ({}));
  const message = typeof b.detail === 'string' ? b.detail : `입력값 또는 요청 오류 (HTTP ${r.status})`;
  // ticketId: 교차 중복(on_other_ticket) 경고에서 그 티켓으로 링크하려고 함께 싣는다.
  return Object.assign(Error(message), {status: r.status, code: b.code, ticketId: b.ticket_id});
}

export async function api(path, credential, signal) {
  const r = await fetch(path, {headers: {Authorization: 'Basic ' + credential}, signal});
  if (!r.ok) throw await failure(r);
  return r.json();
}

/** A change. X-FE-Request is what the backend's cross-site check looks for. */
export async function apiSend(path, credential, method, body) {
  const r = await fetch(path, {
    method,
    headers: {Authorization: 'Basic ' + credential, 'X-FE-Request': '1', 'Content-Type': 'application/json'},
    body: JSON.stringify(body ?? {}),
  });
  if (!r.ok) throw await failure(r);
  return r.json();
}

/** The Korean name is in filename*; the plain one is the fallback. */
export function fileNameFrom(disposition, fallback) {
  const encoded = /filename\*=UTF-8''([^;]+)/i.exec(disposition || '')?.[1];
  if (encoded) return decodeURIComponent(encoded);
  return /filename="([^"]+)"/.exec(disposition || '')?.[1] || fallback;
}

/** A plain link cannot carry the credential header, so the file is fetched here and saved from memory. */
export async function apiDownload(path, credential, fallbackName) {
  const r = await fetch(path, {headers: {Authorization: 'Basic ' + credential}});
  if (!r.ok) throw await failure(r);
  await save(r, fallbackName);
}

/** A file made from a request body (the daily report), with the header the backend's cross-site check looks for. */
export async function apiDownloadPost(path, credential, body, fallbackName) {
  const r = await fetch(path, {
    method: 'POST',
    headers: {Authorization: 'Basic ' + credential, 'X-FE-Request': '1', 'Content-Type': 'application/json'},
    body: JSON.stringify(body),
  });
  if (!r.ok) throw await failure(r);
  await save(r, fallbackName);
}

async function save(r, fallbackName) {
  const name = fileNameFrom(r.headers.get('content-disposition'), fallbackName);
  const url = URL.createObjectURL(await r.blob());
  const link = Object.assign(document.createElement('a'), {href: url, download: name});
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}
