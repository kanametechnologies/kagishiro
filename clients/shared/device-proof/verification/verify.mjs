import { webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';

const { subtle } = webcrypto;
const verificationAlgorithm = { name: 'ECDSA', hash: 'SHA-256' };
const publicKeyAlgorithm = { name: 'ECDSA', namedCurve: 'P-256' };

// The receiver's expected answers come from the review scenario, never
// from the file presented to the extension or the extension's own verdict.
const expectedDefault = {
  itemId: 'demo-01', version: 1, field: 'label', value: 'sample-one', count: 1,
};
const expectedReplacement = {
  itemId: 'review-02', version: 7, field: 'label', value: 'review-seven', count: 2,
};

function decode(fieldName, encoded, length) {
  if (typeof encoded !== 'string' || !/^[A-Za-z0-9_-]+$/.test(encoded)) {
    throw new Error(`${fieldName} must be unpadded base64url`);
  }
  const bytes = Buffer.from(encoded, 'base64url');
  if (bytes.length !== length || bytes.toString('base64url') !== encoded) {
    throw new Error(`${fieldName} must encode exactly ${length} bytes in canonical base64url`);
  }
  return bytes;
}

async function importVerifier(fieldName, encoded) {
  const bytes = decode(fieldName, encoded, 65);
  if (bytes[0] !== 4) {
    throw new Error(`${fieldName} must be an uncompressed P-256 point`);
  }
  return subtle.importKey('raw', bytes, publicKeyAlgorithm, false, ['verify']);
}

async function verifyProof(proof) {
  try {
    const challenge = decode('challenge', proof?.challenge, 32);
    const signature = decode('signature', proof.signature, 64);
    const source = await importVerifier('publicKey', proof.publicKey);
    const control = await importVerifier('otherPublicKey', proof.otherPublicKey);
    const sourceVerified = await subtle.verify(verificationAlgorithm, source, signature, challenge);
    const controlVerified = await subtle.verify(verificationAlgorithm, control, signature, challenge);
    const distinctKeys = proof.publicKey !== proof.otherPublicKey;
    return {
      passed: distinctKeys && sourceVerified && !controlVerified,
      distinctKeys, sourceVerified, controlVerified,
    };
  } catch (error) {
    return { passed: false, error: error.message };
  }
}

function verifyReceipt(receipt, expected) {
  const mismatches = Object.keys(expected).filter(key => receipt?.[key] !== expected[key]);
  return { passed: mismatches.length === 0, mismatches };
}

export async function verifyTranscript(transcript) {
  const first = await verifyProof(transcript?.firstProof);
  const second = await verifyProof(transcript?.proof);
  const distinctChallenges = first.passed && second.passed
    && transcript.firstProof.challenge !== transcript.proof.challenge;
  const sameDevice = first.passed && second.passed
    && transcript.firstProof.publicKey === transcript.proof.publicKey;
  // The runner records these before sending them to the extension. Both
  // challenges returned by verifyProof are canonical 32-byte nonces.
  const issued = transcript?.issuedChallenges;
  const matchesIssuedChallenges = distinctChallenges && Array.isArray(issued) && issued.length === 2
    && issued[0] === transcript.firstProof.challenge && issued[1] === transcript.proof.challenge;
  const defaultReceipt = verifyReceipt(transcript?.defaultReceipt, expectedDefault);
  const fileReceipt = verifyReceipt(transcript?.fileReceipt, expectedReplacement);
  const AC01 = {
    passed: matchesIssuedChallenges && sameDevice,
    first, second, distinctChallenges, sameDevice, matchesIssuedChallenges,
  };
  const AC02 = { passed: defaultReceipt.passed && fileReceipt.passed, defaultReceipt, fileReceipt };
  return { passed: AC01.passed && AC02.passed, AC01, AC02 };
}

const brands = { chrome: 'Google Chrome', edge: 'Microsoft Edge', brave: 'Brave', firefox: 'Firefox' };
const firefoxFileInputError = 'input.setFiles: The command does not support browsing contexts in privileged scope';

function hasRuntimeBrand(transcript) {
  const runtime = transcript.environment;
  if (transcript.browser === 'firefox') {
    return /^moz-extension:\/\//.test(runtime?.page) && /Firefox\/\d+/.test(runtime?.userAgent);
  }
  return Object.hasOwn(brands, transcript.browser) && /^chrome-extension:\/\//.test(runtime?.page)
    && Array.isArray(runtime?.brands) && runtime.brands.some(entry => entry.brand === brands[transcript.browser]);
}

export async function verifyMatrix(transcripts) {
  const browsers = [];
  for (const transcript of transcripts) {
    const { AC01, AC02 } = await verifyTranscript(transcript);
    const { browser, fileReceipt, fileSelection } = transcript;
    const runtimeBrandMatches = hasRuntimeBrand(transcript);
    const firefoxInputUnavailable = browser === 'firefox' && runtimeBrandMatches
      && transcript.installMethod === 'BiDi webExtension.install' && fileReceipt === null
      && fileSelection?.status === 'unmeasured' && fileSelection.reason === firefoxFileInputError;
    const filePassed = AC02.fileReceipt.passed && (!fileSelection || fileSelection.status === 'observed');
    const fileResult = filePassed ? 'verified' : (firefoxInputUnavailable ? 'unmeasured' : 'failed');
    browsers.push({
      browser, browserVersion: transcript.browserVersion, runtimeBrandMatches, AC01,
      defaultReceipt: AC02.defaultReceipt, fileReceipt: { result: fileResult, mismatches: fileReceipt == null ? [] : AC02.fileReceipt.mismatches },
      ...(firefoxInputUnavailable ? { limitation: firefoxFileInputError } : {}),
    });
  }
  const missingBrowsers = Object.keys(brands).filter(name => !browsers.some(row => row.browser === name));
  const complete = browsers.length === 4 && missingBrowsers.length === 0 && browsers.every(row => row.runtimeBrandMatches);
  const fileReceiptsVerified = browsers.filter(row => row.fileReceipt.result === 'verified').length;
  const AC01 = { passed: complete && browsers.every(row => row.AC01.passed) };
  const AC02 = { passed: complete && fileReceiptsVerified > 0 && browsers.every(row =>
    row.defaultReceipt.passed && row.fileReceipt.result !== 'failed'), fileReceiptsVerified };
  return { passed: AC01.passed && AC02.passed, complete, missingBrowsers, AC01, AC02, browsers };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const paths = process.argv.slice(2);
  if (paths.length !== 1 && paths.length !== 4) {
    console.error('Usage: node verify.mjs <one transcript or four brand transcript paths>');
    process.exitCode = 2;
  } else {
    try {
      const transcripts = await Promise.all(paths.map(async path => {
        const text = await readFile(path, 'utf8');
        return JSON.parse(text.replace(/^\uFEFF/, ''));
      }));
      const report = paths.length === 1 ? await verifyTranscript(transcripts[0]) : await verifyMatrix(transcripts);
      console.log(JSON.stringify(report, null, 2));
      process.exitCode = report.passed ? 0 : 1;
    } catch (error) {
      console.error(`Unable to read the browser transcript: ${error.message}`);
      process.exitCode = 2;
    }
  }
}
