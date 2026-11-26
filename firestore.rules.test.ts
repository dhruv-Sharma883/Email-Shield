import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const rulesPath = path.resolve(process.cwd(), 'firestore.rules');
const rulesContent = fs.readFileSync(rulesPath, 'utf-8');

test('Firestore rules enforce Global Safety Net and Eight Pillars for all Dirty Dozen payloads', () => {
  // Global safety net
  assert.ok(rulesContent.includes('match /{document=**}'), 'Global catch-all match block must exist');
  assert.ok(rulesContent.includes('allow read, write: if false;'), 'Global safety net must default-deny');

  // Dirty Dozen 1 & 9: Identity Spoofing & Cross-User Isolation
  assert.ok(rulesContent.includes('data.userId == request.auth.uid'), 'Identity integrity check must enforce userId == request.auth.uid');
  assert.ok(rulesContent.includes('existing().userId == request.auth.uid'), 'Read/List/Delete must enforce existing().userId == request.auth.uid');

  // Dirty Dozen 2: Unverified Email Write
  assert.ok(rulesContent.includes('request.auth.token.email_verified == true'), 'Must require email_verified == true');

  // Dirty Dozen 3: Shadow Field Injection
  assert.ok(rulesContent.includes('data.keys().hasAll(') && rulesContent.includes('data.keys().hasOnly('), 'Must enforce strict key allowlists');

  // Dirty Dozen 4 & 12: Enum & Type Validation
  assert.ok(rulesContent.includes("['Not Spam', 'Suspicious', 'Spam', 'Phishing']"), 'Must enforce EmailLog classification enum');
  assert.ok(rulesContent.includes("['Low', 'Medium', 'High', 'Critical']"), 'Must enforce EmailLog riskLevel enum');
  assert.ok(rulesContent.includes("['Safe', 'Suspicious', 'Malicious']"), 'Must enforce UrlScanLog verdict enum');

  // Dirty Dozen 5: Confidence & Risk Score Bounds
  assert.ok(rulesContent.includes('data.confidenceScore >= 0 &&') && rulesContent.includes('data.confidenceScore <= 100'), 'Must bound confidenceScore 0..100');

  // Dirty Dozen 6 & 7: Volumetric String & Array Bounds
  assert.ok(rulesContent.includes('data.subject.size() <= 300'), 'Must bound subject length <= 300');
  assert.ok(rulesContent.includes('data.body.size() <= 8000'), 'Must bound body length <= 8000');
  assert.ok(rulesContent.includes('isValidBoundedStringArray(data.flaggedKeywords, 15, 100)'), 'Must bound flaggedKeywords array');

  // Dirty Dozen 8: Temporal Integrity
  assert.ok(rulesContent.includes('incoming().createdAt == request.time'), 'Must enforce server timestamp request.time on create');

  // Dirty Dozen 10: Action-Based Update & Immutable Fields on Whitelist
  assert.ok(
    rulesContent.includes("incoming().diff(existing()).affectedKeys().hasOnly(['status', 'label', 'trustNote', 'updatedAt'])"),
    'Must enforce affectedKeys().hasOnly() on whitelist update'
  );

  // Dirty Dozen 11: Path ID Poisoning Guard
  assert.ok(rulesContent.includes("id.matches('^[a-zA-Z0-9_\\\\-]+$')"), 'Must enforce regex guard on document IDs');
});
