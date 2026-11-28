const { test } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID, createHash } = require('node:crypto');
const { mkdtemp, rm } = require('node:fs/promises');
const { tmpdir } = require('node:os');
const path = require('node:path');
const mongoose = require('mongoose');
const { evidencePath, writeEvidence, readEvidenceBytes } = require('../src/services/evidence-storage');
const readEvidence = require('../src/utils/evidence-file');

test('MongoDB evidence survives reconnect and preserves hashes and legacy files', {
  skip: !process.env.TEST_MONGO_URI && 'Set TEST_MONGO_URI to an isolated MongoDB test server.',
}, async () => {
  const dbName = 'storage_test_' + randomUUID().replaceAll('-', '');
  const directory = await mkdtemp(path.join(tmpdir(), 'evidence-storage-'));
  const previous = { storage: process.env.EVIDENCE_STORAGE, directory: process.env.EVIDENCE_DIR };
  try {
    await mongoose.connect(process.env.TEST_MONGO_URI, { dbName });
    process.env.EVIDENCE_DIR = directory;
    delete process.env.EVIDENCE_STORAGE;
    const legacy = 'screenshots/' + randomUUID() + '.png';
    await writeEvidence(legacy, Buffer.from('legacy fixture'), 'image/png');
    process.env.EVIDENCE_STORAGE = 'mongodb';
    for (const [folder, extension, type] of [['screenshots', 'png', 'image/png'], ['reports', 'pdf', 'application/pdf']]) {
      const filename = evidencePath(`${folder}/${randomUUID()}.${extension}`);
      const bytes = Buffer.from('fictional evidence ' + folder);
      const hash = createHash('sha256').update(bytes).digest('hex');
      await writeEvidence(filename, bytes, type);
      await assert.rejects(writeEvidence(filename, Buffer.from('replacement'), type));
      await mongoose.disconnect();
      await mongoose.connect(process.env.TEST_MONGO_URI, { dbName });
      // Stored paths select their provider even if the default changes later.
      delete process.env.EVIDENCE_STORAGE;
      assert.deepEqual((await readEvidence(filename, hash)).bytes, bytes);
      assert.equal((await readEvidence(filename, '0'.repeat(64))).status, 409);
      process.env.EVIDENCE_STORAGE = 'mongodb';
    }
    assert.deepEqual((await readEvidenceBytes(legacy)).bytes, Buffer.from('legacy fixture'));
    assert.equal((await readEvidenceBytes('mongodb:screenshots/missing.png')).status, 404);
    assert.equal((await readEvidenceBytes('mongodb:../secret')).status, 404);
    await assert.rejects(writeEvidence('mongodb:../secret', Buffer.from('x'), 'image/png'));
  } finally {
    if (mongoose.connection.readyState === 1) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
    await rm(directory, { recursive: true, force: true });
    for (const [key, value] of [['EVIDENCE_STORAGE', previous.storage], ['EVIDENCE_DIR', previous.directory]]) {
      if (value === undefined) delete process.env[key]; else process.env[key] = value;
    }
  }
});
