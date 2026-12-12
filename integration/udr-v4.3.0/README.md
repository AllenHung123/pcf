# Clearing the last UE policy identifier on free5GC v4.3.0

The UDR revision pinned by free5GC v4.3.0 is
`db69aa0e5b827306d4b8f1420c98fc13300ead66`. Its UE policy PUT calls
`RestfulAPIPutOne`, which only uses `$set` for existing documents. PCF
`b530bbc` omits `upsis` in a PUT to clear the last identifier. With stock UDR,
the readback still contains the old value and PCF reports an error.

## Apply and verify

Run from this directory with an isolated checkout of the pinned UDR revision,
Go 1.26.2, Python 3 and mongod on PATH. The first run reproduces the failure.

```sh
UDR_SRC=/path/to/udr
python3 verify.py "$UDR_SRC"
git -C "$UDR_SRC" apply --check "$PWD/clear-upsis.patch"
git -C "$UDR_SRC" apply "$PWD/clear-upsis.patch"
python3 verify.py "$UDR_SRC"
```

Rebuild and deploy the patched **UDR** for the change to take effect.
The patch changes only UE policy PUT. Omission of `upsis` now removes that
field in the same MongoDB update. Clients wishing to retain UPSIs must include
them on PUT or use PATCH for partial updates. Other omitted fields retain their
existing behavior. This change does not add conditional PUT support or protect
against concurrent edits between the PCF read and write.

## Coverage

The runner uses Go overlays, a fresh local mongod, the UDR test router with
real GET and PUT handlers, and PCF's UpdateUEPolicyUPSIs over HTTP/2.
No existing MongoDB or running network functions are needed. The test checks
the stored BSON document before and after, including _id, ueId, suppFeat and
optional uePolicySections. Only upsis may disappear. It also checks 201 on
creation and 204 on replacement.

Verified with MongoDB 7.0.48. Stock UDR retained ["Avg5AAE="] and failed the
PCF readback. With the patch, both cases passed and the field was absent.
