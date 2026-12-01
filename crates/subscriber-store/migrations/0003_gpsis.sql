-- Finding a UE by its GPSI (TS 29.505 identity data): the GPSIs of its
-- access and mobility subscription data.
CREATE INDEX subscription_data_gpsis ON subscription_data USING gin ((data -> 'gpsis'))
    WHERE resource = 'am-data';
