// Only activate this extension document after Chrome's SP07-02 TLS check.
const status = document.querySelector('#status');
let loading = false;
new MutationObserver(async () => {
  if (status.dataset.state !== 'verified' || loading) return;
  loading = true;
  try {
    status.id = 'binding-status';
    document.querySelector('#status-request').id = 'status';
    await import('./device.js');
    await import('./delivery.js');
    document.querySelector('#actions').hidden = false;
    document.querySelector('#check').hidden = true;
  } catch {
    status.textContent = '無法啟用設備操作，請核對套件後重新開啟。';
  }
}).observe(status,{attributes:true,attributeFilter:['data-state']});
