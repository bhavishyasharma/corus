-- Subscription data (TS 29.505), one row per resource.
--
-- Each resource is stored as the JSON of its 3GPP data type (for example
-- AuthenticationSubscription), so the TS 29.505 models are the schema: the
-- UDR checks every document against its model before storing it.
--
-- `resource` names the resource type (such as 'authentication-subscription');
-- `key` tells apart resources of one type for one UE (such as the serving
-- network name of an authentication status), and is '' when there is one.
CREATE TABLE subscription_data (
    ue_id      text        NOT NULL,
    resource   text        NOT NULL,
    key        text        NOT NULL DEFAULT '',
    data       jsonb       NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (ue_id, resource, key)
);
