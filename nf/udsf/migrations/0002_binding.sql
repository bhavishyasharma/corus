-- The binding indication a Record was written with (`3gpp-Sbi-Binding`,
-- scope callback; TS 29.500 §6.12.4): where its expiry notification goes
-- should the NF of its callback be gone (ADR 0024).
ALTER TABLE records ADD COLUMN binding text;
