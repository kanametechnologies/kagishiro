// This packaged receiver models each handoff, without writing to the OS clipboard or a website.
const counts = {copy:0,fill:0};
window.deliveryWitness = async (kind, password) => {
  if (!Object.hasOwn(counts,kind) || typeof password !== 'string' || !password) throw Error('invalid delivery');
  const field = document.getElementById(kind);
  field.value = String(++counts[kind]);
  const digest = await crypto.subtle.digest('SHA-256',new TextEncoder().encode(password));
  field.dataset.sha256 = Array.from(new Uint8Array(digest),x=>x.toString(16).padStart(2,'0')).join('');
};
