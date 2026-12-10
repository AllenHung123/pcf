# IP/port URSP integration assessment and demo guide

This document records what was inspected for the IP/port URSP extension. It
does not claim UE, charging, or QoS end-to-end conformance.

## Implementation status

- **Implemented and unit tested in PCF:** Release 17 destination IPv4 address
  and mask, TCP/UDP protocol identifier, single destination port, destination
  port range, multiple rules, precedence ordering, a sole Match-all fallback,
  validation, and compatibility with the previous Match-all YAML.
- **Reused unchanged in PCF:** UE Policy Association lifecycle, Namf
  subscribe/transfer, PTI allocation, T3501 and retransmission, Complete/Reject,
  transaction cleanup, OAuth2, and callbacks.
- **Supported by existing free5GC configuration:** two DNNs on one S-NSSAI,
  one or multiple UPFs, separate UE address pools, and a subscribed default QoS
  per DNN.
- **Implemented but not E2E verified:** delivery and decoding of the new
  descriptors, UE traffic matching, PDU Session reuse/establishment, and actual
  traffic steering. These depend on the AMF and ClaudIA UE implementations.
- **Not established by the inspected configuration:** permanent cumulative
  byte caps of 100,000,000 and 10,000,000 bytes selected by DNN. Do not present
  a grant size or reporting threshold as that cap.

### ClaudIA UE compatibility

Stock UERANSIM v3.2.8 does not implement UE policy delivery. ClaudIA provides a
patched build, but its currently published `ursp-match` and `ursp-establish`
documentation describes matching a command target against an RSD DNN, an FQDN
traffic component, and then Match-all. It does not document decoding or
automatic packet matching for destination IPv4, protocol, or destination port
components. Therefore the documented ClaudIA path is not sufficient evidence
for this task's automatic IP/port steering. Inspect and test the exact patched
UE revision; if it has no IP 3-tuple matcher, extend the UE or use another
Release 17-conformant UE before claiming E2E success.

## PCF wire format

The encoder follows TS 24.526 Release 17 section 5.2:

| Component | Identifier | Value |
|---|---:|---|
| Match-all | `0x01` | none |
| IPv4 remote address | `0x10` | four address octets, then four mask octets |
| Protocol/next header | `0x30` | one octet (`6` TCP, `17` UDP) |
| Single remote port | `0x50` | two octets, network byte order |
| Remote port range | `0x51` | two-octet low then two-octet high limit |

The identifiers are the traffic descriptor component type identifiers of TS
24.526 V17.8.0 Table 5.2.1 (IPv4 remote address type is `00010000`). `0x20`
is not a traffic descriptor type in that table; it is spare, and a UE treats a
rule that carries it as an unknown URSP rule (TS 24.526 section 4.2.3). Earlier
revisions of this encoder sent `0x20` for IPv4 remote addresses.

Lower numeric precedence has higher priority. Rules and RSDs are encoded in
that order. Match-all is exclusive and, when configured, must be the
lowest-priority rule.

## DNN and QoS configuration

Use one S-NSSAI for both DNNs unless the deployment intentionally separates
slices. Add `video` and `lowlatency` in all of these places:

1. Subscriber data: two DNN configurations under the selected S-NSSAI. Set the
   subscribed default 5QI to 9 for `video` and 7 for `lowlatency` if those are
   the desired profiles. Give both an appropriate session AMBR, but do not use
   session AMBR as a cumulative quota.
2. SMF `snssaiInfos[].dnnInfos`: one entry per DNN.
3. SMF `userplaneInformation.upNodes.<UPF>.sNssaiUpfInfos[].dnnUpfInfoList`:
   both DNNs, with non-overlapping UE address pools.
4. SMF UPF `interfaces[].networkInstances`: both DNN names.
5. UPF `dnnList`: both DNNs and the same pools used by the SMF.
6. PCF/UDR SM policy data: enable the intended online charging method and
   charging data for each DNN if charging is being tested.

One UPF can serve both DNNs. Separate UPFs are useful only when the demo needs
visibly different user-plane paths. A 5QI value labels standardized QoS
characteristics; it does not by itself demonstrate latency, scheduling, or a
performance guarantee.

## Charging assessment

The inspected free5GC path is:

1. PCF returns online/offline charging decisions obtained from SM policy data.
2. SMF creates session- or flow-level URRs and maps them to rating groups.
3. SMF sends Nchf Converged Charging create/update/release requests to CHF.
4. A CHF granted unit is installed as a PFCP Volume Quota on the URR.
5. UPF/gtp5g measures total, uplink, and downlink volume independently. At a
   Volume Quota trigger, the inspected gtp5g code reports usage and changes the
   FARs associated with the URR to DROP until a new quota reverses that action.

Each PDU Session has its own SM context, charging ID, URRs, and usage reports,
so simultaneous sessions can be measured independently. Rating groups provide
another separation boundary. Usage reports contain total, uplink, and downlink
values.

The following settings are not cumulative byte allowances:

- SMF `requestedUnit` is the size requested for the next grant. Repeated
  grants continue service.
- CHF `volumeThresholdRate` controls an early reporting threshold.
- CHF `volumeLimit` and `volumeLimitPDU` are used by the inspected SMF as
  volume-limit expiry timers; they are not per-DNN byte counters.
- Session AMBR is a bit-rate limit, not an allowance.

The inspected `chfcfg.yaml` exposes global charging values, not a mapping from
DNN to a lifetime byte allowance. The charging architecture can reserve credit
per rating group, but the exact 100 MB/10 MB requirement is met only if two
distinct rating groups/accounts are provisioned, one byte has a known credit
cost, cumulative debits survive every grant renewal, and CHF returns no new
unit after the account reaches zero. That complete provisioning was not present
in the inspected repository and has not been verified.

Before changing source, try the minimum configuration-only design: assign a
distinct online-charging rating group to each DNN and provision corresponding
ABMF/rating balances of 100,000,000 and 10,000,000 byte-equivalent units. Verify
the unit cost and persistence rather than assuming them. If the deployed
Webconsole/ABMF cannot provision independent persistent rating-group balances,
the minimum source change belongs in CHF/ABMF: persist remaining allowance by
subscriber plus rating group (or DNN/PDU Session), subtract reported cumulative
usage exactly once, cap each new grant at the remaining amount, and return a
zero/final grant at exhaustion. No PCF, custom UPF drop, session switch, or
session-release change is needed.

## Reproducible verification

### 1. Configuration and startup

1. Configure the three PCF rules from `ue-policy-control.md`.
2. Add both DNNs and non-overlapping pools throughout subscriber, SMF, and UPF
   configuration. Start all NFs and confirm NRF registration.
3. Confirm the UE is subscribed to the S-NSSAI and both DNNs. Confirm the AMF
   and the exact ClaudIA patched UE revision support Release 17 UPDP and the
   `0x10`, `0x30`, `0x50`, and `0x51` traffic descriptor components. The
   currently published ClaudIA CLI matcher description is not enough.

### 2. Policy delivery

1. Capture N2/NAS and PCF/AMF logs before UE registration.
2. Register the UE and locate Npcf UE Policy Association Create, Namf
   N1N2MessageSubscribe, and N1N2MessageTransfer.
3. Decode the MANAGE UE POLICY COMMAND. Check rule precedence `10`, `20`, and
   `255`, component bytes `10/30/50`, the exact addresses/masks/ports, and DNNs.
4. Require a matching PTI in MANAGE UE POLICY COMPLETE. A successful Namf
   transfer alone is not proof that the UE accepted the policy.
5. Use ClaudIA's policy display/decoder to prove it retained all three rules.

### 3. PDU Sessions and forwarding

1. Establish or allow the UE to establish suitable `video` and `lowlatency`
   PDU Sessions. Record PDU Session ID, DNN, UE IP, QFI/5QI, SM context ref, UPF,
   PFCP SEID, and URR ID for each.
2. First verify each session independently by binding test traffic to its UE
   interface or source address. This proves forwarding, not automatic URSP.
3. Run captures on the UE, gNB N3, and UPF N3/N6:

   ```sh
   tcpdump -ni any 'host 198.51.100.10 and tcp port 5201'
   tcpdump -ni any 'host 198.51.100.20 and udp port 4000'
   ```

4. Without manually binding a source interface, generate the policy-matched
   traffic from the UE namespace:

   ```sh
   iperf3 -c 198.51.100.10 -p 5201 -n 20M
   iperf3 -c 198.51.100.20 -p 4000 -u -b 5M -t 10
   ```

5. Prove TCP/5201 uses the `video` session, UDP/4000 uses `lowlatency`, and an
   unrelated destination uses the Match-all `video` rule. Correlate UE routing
   decisions, source UE IP, GTP-U TEID, PFCP session, and UPF logs. Also verify
   that an already suitable session is reused instead of creating a duplicate.

### 4. Charging and exhaustion

1. Enable online charging for both distinct rating groups. Record every CHF
   granted unit; do not confuse it with the total allowance.
2. Correlate SMF Nchf requests, CHF responses, PFCP Create/Update URR, gtp5g
   `/proc/gtp5g/urr`, and PFCP usage reports. Check total = uplink + downlink for
   the observed measurement interval and keep the two sessions' URR IDs apart.
3. Send more than 10,000,000 bytes on `lowlatency` and more than 100,000,000 on
   `video`. Sum reported used units plus any final partial report, accounting
   for report-counter resets at grant renewal.
4. At each intended cumulative cap, require evidence that CHF grants no further
   credit and that the existing gtp5g quota-exhaustion path leaves the related
   PDRs dropping traffic. Confirm the other session remains usable.
5. If CHF issues another positive grant, record the result as repeated-grant
   operation, not successful cumulative quota enforcement.

### 5. Regression

Run the PCF unit/race suites, then repeat with `ursp.enabled: false`. Existing
registration and PDU Session behavior must remain unchanged and no UE policy
delivery should start.

## References used for this assessment

- [ETSI TS 124 526 V17.6.0, section 5.2](https://www.etsi.org/deliver/etsi_ts/124500_124599/124526/17.06.00_60/ts_124526v170600p.pdf)
- [free5GC charging setup](https://free5gc.org/guide/Charging/setting/)
- [ClaudIA patched UERANSIM command reference](https://www.claudia5gc.dev/docs/ueransim-commands/)
- [ClaudIA getting started and stock UERANSIM limitation](https://www.claudia5gc.dev/docs/getting-started/)

