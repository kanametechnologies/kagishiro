import { createProof, decodeChallenge } from "./device.js";

const sample = { itemId: "demo-01", version: 1, fields: { label: "sample-one" } };
const prove = document.querySelector("#prove");
const challengeInput = document.querySelector("#challenge");
const proof = document.querySelector("#proof");
const fileInput = document.querySelector("#fixture");
const fieldSelect = document.querySelector("#field");
const deliver = document.querySelector("#deliver");
const receipt = document.querySelector("#receipt");
const count = document.querySelector("#count");
const receiver = new Worker(new URL("./receiver.js", import.meta.url));

function show(element, data) {
  element.textContent = JSON.stringify(data, null, 2);
}

prove.addEventListener("click", async () => {
  prove.disabled = true;
  proof.textContent = "";
  const supplied = challengeInput.value;
  challengeInput.value = "";
  try {
    const challenge = supplied ? decodeChallenge(supplied) : crypto.getRandomValues(new Uint8Array(32));
    const result = await createProof(challenge);
    show(proof, { ...result, challengeSource: supplied ? "verifier-input" : "page-generated" });
  } catch (error) {
    show(proof, { error: error.name, message: error.message });
  } finally {
    prove.disabled = false;
  }
});

function validateFixture(data) {
  if (!data || typeof data.itemId !== "string" || !data.itemId ||
      !Number.isSafeInteger(data.version) || data.version < 1 ||
      !data.fields || typeof data.fields !== "object" || Array.isArray(data.fields)) {
    throw new Error("測資需要 itemId、正整數 version 與 fields 物件");
  }
  const names = Object.keys(data.fields);
  if (!names.length || names.some(name => !name || typeof data.fields[name] !== "string")) {
    throw new Error("測資至少要有一個具名的字串欄位");
  }
}

let fixture = sample;
fileInput.addEventListener("change", async () => {
  const file = fileInput.files[0];
  fixture = null;
  deliver.disabled = true;
  fieldSelect.replaceChildren();
  receipt.textContent = "";
  try {
    const data = file ? JSON.parse(await file.text()) : sample;
    if (file !== fileInput.files[0]) return;
    validateFixture(data);
    for (const name of Object.keys(data.fields)) {
      fieldSelect.add(new Option(name, name));
    }
    if (Object.hasOwn(data.fields, "label")) fieldSelect.value = "label";
    fixture = data;
    deliver.disabled = false;
  } catch (error) {
    if (file === fileInput.files[0]) show(receipt, { error: error.message });
  }
});

deliver.addEventListener("click", () => {
  const field = fieldSelect.value;
  if (!fixture || !Object.hasOwn(fixture.fields, field)) return;
  deliver.disabled = true;
  fileInput.disabled = true;
  fieldSelect.disabled = true;
  receipt.textContent = "";
  receiver.postMessage({
    itemId: fixture.itemId, version: fixture.version, field, value: fixture.fields[field]
  });
});

receiver.onmessage = ({ data }) => {
  show(receipt, data);
  if (!data.error) count.value = String(data.count);
  fileInput.disabled = false;
  fieldSelect.disabled = false;
  deliver.disabled = !fixture;
};
receiver.onerror = () => {
  show(receipt, { error: "合成收件者無法運行，請重新開啟實驗頁" });
  fileInput.disabled = true;
  fieldSelect.disabled = true;
  deliver.disabled = true;
};
