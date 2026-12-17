-- Optional storage for PdoCredentialTableRepository only.
CREATE TABLE UserCredential (
    credential_id BLOB NOT NULL PRIMARY KEY,
    user_id TEXT NOT NULL COLLATE BINARY,
    credential TEXT NOT NULL COLLATE BINARY
) WITHOUT ROWID;
CREATE INDEX user_credential_owner ON UserCredential (user_id);
