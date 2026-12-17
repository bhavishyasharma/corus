-- Change notifications carry the operation as well as the key:
-- {"ueId", "resource", "key", "op"}, with op INSERT, UPDATE or DELETE.
-- Ud's SOAP notifications (TS 29.335 §6.7) tell add, modify and delete
-- apart.
CREATE OR REPLACE FUNCTION subscription_data_notify() RETURNS trigger AS $$
DECLARE
    r subscription_data;
BEGIN
    IF TG_OP = 'DELETE' THEN
        r := OLD;
    ELSE
        r := NEW;
    END IF;
    PERFORM pg_notify(
        'subscription_data',
        json_build_object('ueId', r.ue_id, 'resource', r.resource, 'key', r.key, 'op', TG_OP)::text
    );
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;
