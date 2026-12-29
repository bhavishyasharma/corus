-- Finding the members of a group (TS 29.505 GroupIdentifiers): the internal
-- group IDs of the UEs' access and mobility subscription data.
CREATE INDEX subscription_data_groups ON subscription_data USING gin ((data -> 'internalGroupIds'))
    WHERE resource = 'am-data';
