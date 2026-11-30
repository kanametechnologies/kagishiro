// Only the selected synthetic field reaches this worker. Each page owns its
// receiver; the sender cannot advance the receipt counter by changing its UI.
let count = 0;
self.onmessage = ({ data }) => {
  const { itemId, version, field, value } = data;
  if (typeof itemId !== "string" || !itemId || !Number.isSafeInteger(version) || version < 1 ||
      typeof field !== "string" || !field || typeof value !== "string") {
    self.postMessage({ error: "收件資料格式錯誤" });
    return;
  }
  count += 1;
  self.postMessage({ itemId, version, field, value, count });
};
