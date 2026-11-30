// Observe only actual receipts emitted by the unchanged 01A worker.
const receiverId = crypto.randomUUID();
let lastReceipt = null;
const send = self.postMessage.bind(self);
self.postMessage = (reply) => {
  if (Number.isInteger(reply.count)) lastReceipt = reply;
  send(reply);
};
importScripts("./receiver.js");
const accept = self.onmessage;
self.onmessage = event => {
  if (event.data?.inspect === true && event.ports.length === 1) {
    event.ports[0].postMessage({ receiverId, count: lastReceipt?.count ?? 0, lastReceipt });
    event.ports[0].close();
    return;
  }
  accept(event);
};
