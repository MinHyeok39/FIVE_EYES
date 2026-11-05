export async function api(path, credential, signal) {
  const r = await fetch(path, {headers: {Authorization: 'Basic ' + credential}, signal});
  if (!r.ok) {
    const b = await r.json().catch(() => ({}));
    const message = typeof b.detail === 'string' ? b.detail : `입력값 또는 요청 오류 (HTTP ${r.status})`;
    throw Object.assign(Error(message), {status: r.status});
  }
  return r.json();
}
