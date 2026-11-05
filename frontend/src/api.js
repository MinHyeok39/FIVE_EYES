export async function api(path, credential, signal) {
  const r = await fetch(path, {headers: {Authorization: 'Basic ' + credential}, signal});
  if (!r.ok) {
    const b = await r.json().catch(() => ({}));
    throw Error(b.detail || `HTTP ${r.status}`);
  }
  return r.json();
}
