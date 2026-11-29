-- The UDSF's Records (TS 29.598): in the schema the UDSF is configured
-- with (`udsf` by default), so it can share a database with the UDR.
--
-- A Record's meta is its RecordMeta as JSON; `expires` is its TTL, for the
-- sweep. Each change gives a Record a new version from `record_version`:
-- its ETag.
CREATE SEQUENCE record_version;

CREATE TABLE records (
    realm    text        NOT NULL,
    storage  text        NOT NULL,
    id       text        NOT NULL,
    meta     jsonb       NOT NULL,
    version  bigint      NOT NULL,
    modified timestamptz NOT NULL,
    expires  timestamptz,
    PRIMARY KEY (realm, storage, id)
);

-- Searches compare tags by containment, a Record without tags having
-- none (`COALESCE(meta->'tags', '{}') @> …`).
CREATE INDEX records_tags ON records USING gin ((COALESCE(meta->'tags', '{}'::jsonb)));
CREATE INDEX records_expires ON records (expires) WHERE expires IS NOT NULL;

-- A Record's Blocks, in the order they were added.
CREATE TABLE blocks (
    realm        text   NOT NULL,
    storage      text   NOT NULL,
    record_id    text   NOT NULL,
    block_id     text   NOT NULL,
    content_type text   NOT NULL,
    body         bytea  NOT NULL,
    position     bigserial,
    PRIMARY KEY (realm, storage, record_id, block_id),
    FOREIGN KEY (realm, storage, record_id) REFERENCES records ON DELETE CASCADE
);
