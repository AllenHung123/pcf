# UE Policy Control (Release 17 initial scope)

The PCF supports a fixed, non-roaming URSP policy and delivers it through
`Namf_Communication`, rather than returning it in the Npcf Create response.

## Configuration

Add `ursp` below `configuration` in `pcfcfg.yaml`:

```yaml
configuration:
  ursp:
    enabled: true
    plmnId:
      mcc: "001"
      mnc: "01"
    upsc: 1
    t3501: 30s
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

The fixed policy is limited to non-roaming, 3GPP access. The reference profile
uses IPv4 and SSC mode 1. OS/application identifiers, IPv6, local address/port,
FQDN and dynamic traffic descriptors, UDR or Webconsole policy updates, and
SMF/UPF/RAN changes are not implemented.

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
