corus AMF VNF package - testing information (ETSI GS NFV-SOL 004 §4.3.4)

After instantiation, the VNF serves only its provisioning MnS (TS 28.532,
RESTful solution set) at the "mns" connection point, port 8080, root
/ProvMnS/v19. Until the EM creates its managed objects, GET on the root
returns no ManagedElement.

Acceptance:
1. All pods of the deployment are ready: Deployment corus-amf and
   StatefulSet corus-amf-store.
2. The EM creates a ManagedElement with one AmfFunction (TS 28.541) whose
   ManagedNFService sAP uses the "sbi" connection point's address and port
   8000, and whose EP_N2 localAddress uses the "n2" connection point's
   address and port 38412. The AMF reports managedNFProfile.nfInstanceID.
3. The AMF registers with the NRF of its PLMN
   (nrf.5gc.mnc<MNC>.mcc<MCC>.3gppnetwork.org, TS 23.003 §28.3.2.3).
4. A gNB completes NG Setup at the "n2" connection point, and a UE
   registers.
5. After the corus-amf pod is deleted, its replacement serves with the same
   managed objects and NF Instance ID, without the EM doing anything.
