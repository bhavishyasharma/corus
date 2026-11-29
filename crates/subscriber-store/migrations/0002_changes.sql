-- Announce every change to subscription data on the `subscription_data`
-- channel, with the resource's key as JSON: {"ueId", "resource", "key"}.
-- The UDR listens, to notify the NFs subscribed to the data (such as the
-- PCF to policy data, TS 29.519), whoever made the change: the UDR itself
-- or a provisioning tool writing the store directly.
CREATE FUNCTION subscription_data_notify() RETURNS trigger AS $$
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
        json_build_object('ueId', r.ue_id, 'resource', r.resource, 'key', r.key)::text
    );
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER subscription_data_changed
    AFTER INSERT OR UPDATE OR DELETE ON subscription_data
    FOR EACH ROW EXECUTE FUNCTION subscription_data_notify();
