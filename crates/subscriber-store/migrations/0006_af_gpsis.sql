-- Finding a UE by a GPSI that a particular AF knows it by (TS 29.505
-- IdentityData: afIdGpsis, applicationPortIds, mtcProviderGpsis).
CREATE INDEX subscription_data_af_gpsis ON subscription_data USING gin (
    jsonb_path_query_array(data, '$.*.*')
) WHERE resource = 'identity-data';
