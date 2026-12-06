async function seed({master, source, versions}) {
  const {createHeader, unlock, proof} = await import('./login.js');
  const {encryptItem} = await import('./keys.js');
  const {attachmentCrypt, un64, base64} = await import('./archive.js');
  const header = await createHeader(master);
  const {key, profile, signer} = await unlock(header, master);
  globalThis.signHistoryChallenge = challenge => proof(signer, header.vault, challenge);
  const rows = [];
  for (const entry of versions) {
    const {item, version, fields} = entry;
    const ciphertext = await encryptItem(profile, key, item, version, fields);
    const attachments = [];
    for (const {name, plain} of entry.attachments) {
      const cipher = await attachmentCrypt('encrypt', key,
        {source, vault:header.vault, item, version}, {name, revision:version}, un64(plain));
      attachments.push({name, blob:base64(cipher)});
    }
    rows.push({item, version, ciphertext, attachments});
  }
  return {header, rows};
}
