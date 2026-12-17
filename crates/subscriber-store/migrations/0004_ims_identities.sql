-- Finding a subscriber by an IMS identity (ADR 0020): the public identities
-- of its IMS profile (TS 29.562 ImsProfileData) and its private identities
-- (PrivateIdentities). The HSS looks up both over Ud, and the UDR's
-- Nudr_GroupIDmap resolves them for the NRF.
CREATE INDEX subscription_data_impus ON subscription_data USING gin (
    jsonb_path_query_array(data, '$.imsServiceProfiles[*].publicIdentifierList[*].publicIdentity.imsPublicId')
) WHERE resource = 'ims-profile-data';

CREATE INDEX subscription_data_impis ON subscription_data USING gin (
    jsonb_path_query_array(data, '$.privateIdentities[*] ? (@.privateIdentityType == "IMPI").privateIdentity')
) WHERE resource = 'ims-private-identities';
