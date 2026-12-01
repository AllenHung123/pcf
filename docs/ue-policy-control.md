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
          matchAll: true
        routeSelectionDescriptors:
          - precedence: 10
            sscMode: 1
            snssai:
              sst: 1
              sd: "010203"
            dnn: internet
            pduSessionType: IPV4
```

The initial subset accepts only a match-all traffic descriptor. Route
selection descriptors support SSC mode, S-NSSAI, DNN and PDU session type
(`IPV4`, `IPV6`, `IPV4V6`, `UNSTRUCTURED` or `ETHERNET`). Invalid or
unsupported input fails configuration validation and is never converted to a
match-all rule.

A match-all traffic descriptor applies the same route selection to all matching
UE traffic. It cannot demonstrate or validate automatic per-application traffic
steering; that requires an application-specific traffic descriptor, which is
outside this MVP.

`t3501` is network-dependent and defaults to 30 seconds when omitted. The PCF
retransmits the saved command on expiries one through four and aborts on the
fifth expiry.

## Runtime contract

- Create, Read, Update and Delete use the dedicated UE policy association
  store. They do not share AM or SM policy state.
- A non-roaming Create response contains `suppFeat` and the association
  request, but no delivery `uePolicy` value.
- Create persists and returns the association before delivery begins. Delivery
  then discovers the serving AMF, creates one UPDP N1 subscription, creates the
  transaction before transfer, and sends a multipart N1N2 Message Transfer.
- If AMF rejects the transfer because registration or handover is ongoing, the
  association and subscription remain. The PCF retries only after an AMF
  `retryAfter` timer or a negotiated `CON_STATE_CH` notification reporting
  `CONNECTED`; delivery attempts are capped at five. Without either trigger,
  the failed delivery is observable but is not left pending; a later UE policy
  request can start a new bounded procedure.
- N1 replies use
  `/npcf-callback/v1/ue-policy/{associationId}/n1-message-notify`.
- Transfer failures use the separate
  `/npcf-callback/v1/ue-policy/{associationId}/transfer-failure` callback.
- Complete, Reject, transfer failure and Delete stop T3501. Reject results are
  tracked per failed UPSC/instruction; instructions omitted from the result are
  not marked failed.
- Delete first retires local delivery and stops timers. A successful unsubscribe
  or AMF 404 completes cleanup. Other failures retain observable compensation
  state so a repeated Delete can retry the unsubscribe.
- PTIs are never reused within an association. Association generations, timer
  generations, subscription IDs, transfer URIs and transaction callback values
  reject delayed notifications from earlier work.
- TS 29.500 does not use OAuth access tokens for notification callbacks.
  Callback identifiers correlate state but do not authenticate the AMF; source
  authentication therefore depends on trusted SBI transport/network controls.

The serving AMF must implement Release 17 UPDP transparent transport between
Namf multipart N1 data and protected NAS UL/DL transport. PCF changes alone do
not provide that AMF behavior or real-UE conformance.

The fixed policy is limited to non-roaming, 3GPP access. The reference profile
uses IPv4 and SSC mode 1. App-specific/FQDN/IP traffic descriptors, UDR or
Webconsole policy updates, and SMF/UPF/RAN changes are not implemented.
