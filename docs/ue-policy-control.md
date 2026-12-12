# UE Policy Control (Release 17 initial scope)

The PCF supports subscriber-specific, non-roaming URSP policy and delivers it through
`Namf_Communication`, rather than returning it in the Npcf Create response.

In UDR mode, the PCF reads the UE's `UEPolicySet` from UDR at
`/nudr-dr/v2/policy-data/ues/{supi}/ue-policy-set` during Create. The
`uePolicySections` map must contain a Base64 UPSI key and matching `upsi`
value (three PLMN octets followed by two UPSC octets), plus a Base64
`uePolicySectionInfo` value containing TS 24.501 UE policy section contents.
This implementation delivers only URSP parts for the configured PLMN. A malformed
section fails Create. An existing document with no sections intentionally
selects no policy and never activates the fallback.

Stock free5GC v4.3.0 UDR retains old UPSIs when a PUT omits the field.
Clearing the last identifier requires the [UDR patch and MongoDB verification](../integration/udr-v4.3.0/README.md).
PCF detects a failed clear by reading the document back.

## Configuration

Add `ursp` below `configuration` in `pcfcfg.yaml`:

```yaml
configuration:
  ursp:
    enabled: true
    source: udr
    plmnId:
      mcc: "001"
      mnc: "01"
    t3501: 30s
    refreshInterval: 30s
```

When `source` is omitted or empty, a nonempty `rules` list selects local mode
for compatibility with older configurations. Otherwise the default is UDR.
An explicit `source: udr` rejects local rules and nonzero `upsc`.

To use predefined rules for a known subscriber whose policy document is
missing, add the optional `fallback` block under `configuration.ursp`.
Keep the top-level `rules` and `upsc` out of UDR mode.

```yaml
configuration:
  ursp:
    enabled: true
    source: udr
    plmnId: {mcc: "001", mnc: "01"}
    fallback:
      upsc: 1
      rules:
        - precedence: 255
          trafficDescriptor: {matchAll: true}
          routeSelectionDescriptors:
            - precedence: 1
              sscMode: 1
              pduSessionType: IPV4
```

TS 29.525 Rel-17 §4.2.2.2.1.0 permits predefined sections. This PCF uses
a successful UDR AM policy lookup as evidence of a known subscriber when
the UE policy GET reports 404 DATA_NOT_FOUND or UE_POLICY_NOT_FOUND.
An unknown user gets 400 USER_UNKNOWN. Without a configured fallback,
a missing policy document yields 400 ERROR_REQUEST_PARAMETERS. Transport
failures and 5xx responses do not select defaults.

After UE confirmation, refresh or Delete rechecks UDR. If the document
is still missing, PCF sends the confirmed default section and UPSIs in a
PUT with `If-None-Match: *`. The stored document then takes precedence
over subsequent YAML changes. If provisioning has already created the
document, PCF updates only UPSIs. On servers ignoring conditional PUT
(including the free5GC v4.3.0 handler), a concurrent provisioning write
between the final GET and PUT can still be overwritten.

In UDR mode the PCF polls UDR every `refreshInterval`
(default 30 seconds) for each live
association. A changed section starts a PCF-initiated delivery after the
current T3501 procedure ends; PCF restart is not required. A local demo policy
is read only at startup.

UE policy associations and T3501 transactions remain in PCF memory. An actual
PCF restart discards them; the AMF must establish a new association before
delivery resumes. This change does not restore AM/SM policy contexts after a
restart, including the SM policy `USER_UNKNOWN` case.

This example explicitly selects `source: local` for a demo. It uses one policy for every UE and is
unsuitable for subscriber-specific provisioning:

```yaml
configuration:
  ursp:
    enabled: true
    source: local
    plmnId: {mcc: "001", mnc: "01"}
    upsc: 1
    rules:
      - precedence: 10
        trafficDescriptor:
          destinationIPv4: 198.51.100.20/32
          protocol: UDP
          destinationPort: 4000
        routeSelectionDescriptors:
          - precedence: 10
            sscMode: 1
            snssai:
              sst: 1
              sd: "010203"
            dnn: lowlatency
            pduSessionType: IPV4
      - precedence: 20
        trafficDescriptor:
          destinationIPv4: 198.51.100.10/32
          protocol: TCP
          destinationPort: 5201
        routeSelectionDescriptors:
          - precedence: 10
            sscMode: 1
            snssai:
              sst: 1
              sd: "010203"
            dnn: video
            pduSessionType: IPV4
      - precedence: 255
        trafficDescriptor:
          matchAll: true
        routeSelectionDescriptors:
          - precedence: 10
            sscMode: 1
            snssai:
              sst: 1
              sd: "010203"
            dnn: video
            pduSessionType: IPV4
```

`enabled` defaults to false. While it is false, or when the `ursp` section is
absent, the PCF behaves like a PCF without this feature: Create, Read, Update
(`/update`) and Delete of `npcf-ue-policy-control/v1/policies` answer
`501 Not Implemented`, no association is created and the AMF is never called.
An AMF that has UE policy association creation enabled must therefore run with
a PCF that has `ursp.enabled: true`.

Traffic descriptors support Match-all or a combination of a destination IPv4
CIDR prefix, `TCP`/`UDP`, and either a single destination port or a destination
port range. A range is written as `destinationPortRange: {low: 4000, high:
4010}`. Route selection descriptors support SSC mode, S-NSSAI, DNN and PDU
session type (`IPV4`, `IPV6`, `IPV4V6`, `UNSTRUCTURED` or `ETHERNET`). Invalid
or unsupported input fails configuration validation and is never converted to
a Match-all rule.

Lower numeric precedence values have higher priority. The encoder orders rules
and route selection descriptors by precedence without modifying configuration.
If present, the sole Match-all rule must have lower priority than every specific
rule. A Match-all component cannot be combined with an IP, protocol or port
component.

`t3501` is network-dependent and defaults to 30 seconds when omitted. The PCF
retransmits the saved command on expiries one through four and aborts on the
fifth expiry.

`temporaryRejectRetry` (optional, default `2s`) is the interval before the PCF
retries a transfer that the AMF rejected with a temporary 409 cause but without
`retryAfter`.

## Runtime contract

- Create, Read, Update and Delete use the dedicated UE policy association
  store. They do not share AM or SM policy state.
- A non-roaming Create response contains `suppFeat` and the association
  request, but no delivery `uePolicy` value.
- Create persists and returns the association before delivery begins. Delivery
  then discovers the serving AMF, creates one UPDP N1 subscription, creates the
  transaction before transfer, and sends a multipart N1N2 Message Transfer.
- A UE STATE INDICATION in `uePolReq` supplies the UPSIs actually stored by
  the UE. The PCF adds missing sections and deletes UPSIs absent from the
  desired UDR set for the configured PLMN. If no instruction is needed, it
  creates no AMF N1 subscription or transaction.
- COMPLETE records every successful instruction. On REJECT, only instructions
  absent from the failure results are recorded as successful. The PCF PATCHes
  the resulting UPSI list to UDR, including an empty list after all sections
  are deleted.
- The same SUPI on 3GPP and non-3GPP access in one serving PLMN shares one
  association. Different serving PLMNs can have separate associations; the
  current non-roaming URSP subset still provisions only `ursp.plmnId`.
- If AMF rejects the transfer because registration or handover is ongoing
  (409 `TEMPORARY_REJECT_REGISTRATION_ONGOING`,
  `TEMPORARY_REJECT_HANDOVER_ONGOING` or `HIGHER_PRIORITY_REQUEST_ONGOING`),
  the association and subscription remain. The PCF retries after the AMF
  `retryAfter` timer when one is given, or after a negotiated `CON_STATE_CH`
  notification reporting `CONNECTED`. When the AMF gives neither (`retryAfter`
  is optional in TS 29.518), the PCF retries after `ursp.temporaryRejectRetry`
  (default 2 seconds). Delivery attempts are capped at five; a later UE policy
  request can start a new bounded procedure.
- N1 replies use
  `/npcf-callback/v1/ue-policy/{associationId}/n1-message-notify`.
- Transfer failures use the separate
  `/npcf-callback/v1/ue-policy/{associationId}/transfer-failure` callback.
- Complete, Reject, transfer failure and Delete stop T3501. Reject results are
  tracked per failed UPSC/instruction; instructions omitted from the result are
  not marked failed.
- A UE disconnect stops an in-flight T3501 procedure when the AMF sends a
  transfer-failure notification. Association cleanup occurs on AMF Delete;
  a disconnect without that notification or Delete is not independently
  detected by the PCF.
- Delete first retires local delivery and stops timers. If a transfer to the AMF
  is already in flight, Delete waits for it without holding the PCF-wide
  association lock, so Create and Delete of other SUPIs are not delayed. A
  successful unsubscribe
  or AMF 404 completes cleanup. Other failures retain observable compensation
  state so a repeated Delete can retry the unsubscribe; that pending
  compensation does not block a new Create for the same SUPI.
- If N1N2MessageSubscribe failed with an unknown outcome and no subscription ID
  was received, there is nothing the PCF can unsubscribe. Delete then removes
  the association locally, logs a warning and answers 204. A later successful
  subscription of a live association clears the unknown state.
- PCF-initiated procedures use PTI values 80H-FEH (TS 24.501 D.1.2; 01H-77H
  belong to the UE), allocated in order and never reused within an
  association, so one association can run at most 127 procedures; after that a
  new procedure needs the association to be deleted and created again.
  Association generations, timer
  generations, subscription IDs, transfer URIs and transaction callback values
  reject delayed notifications from earlier work.
- TS 29.500 does not use OAuth access tokens for notification callbacks.
  Callback identifiers correlate state but do not authenticate the AMF; source
  authentication therefore depends on trusted SBI transport/network controls.

The serving AMF must implement Release 17 UPDP transparent transport between
Namf multipart N1 data and protected NAS UL/DL transport. PCF changes alone do
not provide that AMF behavior or real-UE conformance.

This implementation remains limited to non-roaming URSP for the configured
PLMN. The reference profile uses IPv4 and SSC mode 1. The generated Rel-17
API model has only `accessType`, so a dual-access association records an empty
access type after the second Create rather than exposing an `accessTypes`
array. OS/application identifiers, IPv6, local address/port, FQDN, other
dynamic traffic descriptors, Webconsole policy editing, and SMF/UPF/RAN
changes are outside this implementation.

## Metrics and logs

When `configuration.metrics.enable` is true, the PCF exports three UE policy
business metrics. The namespace is `configuration.metrics.namespace` (default
`free5gc`) and the subsystem is `pcf_business`; like other free5GC business
metrics they carry no `nf_type` label.

| Metric | Type | Labels | Updated when |
|---|---|---|---|
| `free5gc_pcf_business_ue_policy_associations` | gauge, computed at scrape | none | number of live UE policy associations |
| `free5gc_pcf_business_ue_policy_delivery_total` | counter | `result`: `complete`, `rejected`, `failed`, `timed_out` | a transaction ends: MANAGE UE POLICY COMPLETE, MANAGE UE POLICY COMMAND REJECT, N1N2MessageTransfer failure (HTTP error, cause not accepted, or AMF transfer-failure notification), fifth T3501 expiry |
| `free5gc_pcf_business_ue_policy_retry_total` | counter | `reason`: `t3501_expiry`, `retry_after`, `awaiting_connectivity` | a T3501 retransmission (expiry one to four), a retry scheduled after an AMF temporary rejection, a delivery left waiting for a `CON_STATE_CH` `CONNECTED` report |

Every label value is created at zero when the PCF starts, so an idle PCF
reports `0` and the first event is visible to `increase()`/`rate()`. A Delete
that cancels an active transaction is not counted as a delivery result.

The PCF logs at Info level when it receives MANAGE UE POLICY COMPLETE, when it
receives MANAGE UE POLICY COMMAND REJECT (with UPSC, failed instruction order
and cause for each failed instruction), on each T3501 retransmission and on the
fifth T3501 expiry, when a transfer fails, and when it does not deliver URSP
because the serving PLMN differs from `ursp.plmnId`, the access type is not
3GPP access, or the association is a roaming one. An undecodable UE response is
logged at Warning level with its bytes.
