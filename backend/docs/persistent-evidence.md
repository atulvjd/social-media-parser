# Persistent evidence on Render

Set `EVIDENCE_STORAGE=mongodb` in the backend environment to save new screenshots
and report PDFs privately in the existing MongoDB database using GridFS.
`MONGO_URI` stays on the backend. No database credentials belong in React.

PostgreSQL records save a `mongodb:` path. Downloads still pass through Express
case authorization and SHA-256 verification; files have no public download URL.
Old local paths continue to use `EVIDENCE_DIR`, and existing Vercel Blob support
remains available. Changing this setting does not migrate existing evidence.
Download and preserve any existing local evidence before redeploying a service
whose disk is temporary. Files already lost from that disk cannot be recovered.

GridFS shares the database storage allowance with OCR artifacts. Monitor usage
in Atlas; this does not provide unlimited storage or a backup. Keep independent
backups for records that must be retained.

## Admin creation

Signed-in admins can use Admin tools → Create a user → Admin. The existing
`POST /api/users` request now also accepts `role: "admin"`; its response shape
is unchanged. Authentication, admin authorization, password hashing and audit
recording remain required. Examiner and reviewer accounts cannot create admins.

## Verification

Run `npm test` from `backend/` with `TEST_DATABASE_URL` and `TEST_MONGO_URI` set
to local test servers, plus `psql` and Tesseract installed. Tests use temporary
schemas/databases and fictional fixtures. They cover admin creation permissions,
GridFS persistence across reconnects, immutable filenames, hashes, screenshot
upload, OCR, approved PDF downloads and print audit events.
