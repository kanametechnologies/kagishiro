// A new extension background instance always starts locked. All data is synthetic.
const runtime = (globalThis.browser ?? chrome).runtime;
const instance = crypto.randomUUID();
let unlocked = false;

runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== runtime.id || sender.url !== runtime.getURL("index.html")) return;
  if (!["lock", "unlock", "permit"].includes(message?.action)) return;
  if (message.action === "lock") unlocked = false;
  if (message.action === "unlock") unlocked = message.phrase === "sample-unlock";
  reply({ action: message.action, instance, allowed: unlocked });
});
