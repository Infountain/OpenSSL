[Learning hub](README.md) / Core lessons

# A fan controller from input to update

A small electronic control unit (ECU) receives a requested fan duty cycle from a gateway. A duty cycle of 40% means the drive signal is on for 40% of each period. The ECU also receives firmware over the air (OTA). Keep a notebook with three columns for each decision — **input, evidence, action**.

## 1. Draw the device

```text
Release service → update transport → inactive flash slot
                                         ↓
Protected boot code + trusted key → trial boot → confirmed firmware
                                                       ↓
Gateway → vehicle network → command receiver → local safety checks → fan
```

A trust boundary is a point where the receiver needs independent grounds to accept data. Circle the inputs from the transport and the vehicle network. Put the release signing key at the release service. Put its trusted public key in protected device storage. Draw a separate shared command key at the gateway and receiver.

**Exercise** — A correct sender requests 0% while the motor is hot. Which checks could pass?

<details><summary>Compare your reasoning</summary>

Length, authentication, freshness and numeric range can all pass. A local temperature policy still has to decide whether to allow the request. Define the response to a missing sensor or missing command with the safety engineer. A universal default speed would assume facts about the hardware.

</details>

## 2. Read a frame in C

Run `make frame` and open [frame.c](labs/frame.c). The first byte selects command 1. The next two bytes encode the payload length, most significant byte first. The receiver has room for 32 payload bytes.

| Bytes in hexadecimal | Interpretation | Decision |
|---|---|---|
| `01 00 01 2A` | One byte carrying decimal 42 | Accept |
| `01 00 02 2A` | Two promised, one present | Reject |
| `01 01 00 2A` | Length 256 | Reject |

Find the check that runs before reading the header. C evaluates the operands of logical OR from left to right and stops once one is true. This keeps the first read inside the supplied buffer, assuming the caller supplied its actual size. After the header check, subtracting three from the size is safe. Exact agreement prevents extra bytes from being silently ignored. The separate capacity check rejects a complete 33-byte payload.

**Try it** — Add a test row `{"header only", {1,0,1}, 3, false},` inside the cases array. Predict the result and rerun. An accepted frame still has no evidence of origin.

## 3. Choose the evidence

| Device decision | Tool | Assumption |
|---|---|---|
| Compare image bytes with a release record | SHA-256 digest | The expected digest is trusted |
| Authorize a software release | Digital signature | The verification key is provisioned independently |
| Authenticate a command between two peers | HMAC, a keyed message authentication code | Both peers protect a shared secret |
| Keep telemetry private in transit | Authenticated encryption through a supported protocol such as TLS | Peers validate identity and manage session state |

**Exercise** — Should every ECU receive the release signing key? Write down who could issue an update if every verifier also had signing authority. With signatures, a fleet can verify releases using only public keys. With a shared MAC key, each holder can produce tags. This matters when deciding how widely to share a key.

## 4. Review a release

Run `make update` and trace [update.py](labs/update.py) from `package` to `decide`. A manifest is a small record describing an image. Here it contains four board ID bytes, a four-byte unsigned version in big-endian order and the 32-byte SHA-256 digest of the image. OpenSSL signs those 40 bytes with a temporary RSA key.

The controller expects ECU1 and allows versions 7 and above. Before running, predict which rows have a valid signature over the received manifest.

| Case | Expected decision | Why |
|---|---|---|
| Release 8 | Eligible for trial | All checks pass |
| Changed bytes | Image mismatch | Signed record is intact but the payload differs |
| Changed version | Verification failed | The signature covers version 6 and the record says 8 |
| Another model | Wrong board | A valid release belongs to ECU2 |
| Release 6 | Rollback | A genuine release is below the stored floor |
| Short record | Invalid format | The record is incomplete |

**Try it** — Change the version of `good` from 8 to 7. The first case still passes because equality is allowed. Decide whether reinstalling the current release should be permitted for recovery. Restore the value after the exercise.

The lab combines the release service and verifier in one process. A real secure boot chain starts with protected code that verifies the next stage before execution. It must bind the bytes checked to the bytes executed. This simulation has no protected storage or bootloader.

## 5. Track a command

Run `make messages` and inspect [messages.py](labs/messages.py). Each message contains a two-byte stream ID, four-byte counter and one-byte duty percentage. The sender authenticates all seven bytes. The receiver keeps the last accepted counter for this single stream.

Read the counter trace **1 → 1 → 9 → 3 → 2**. The second 1 is authentic but stale. The modified message at 9 fails authentication. The authentic 3 asks for 120%. Neither advances state, so 2 can still pass. The stored counters should be **1, 1, 1, 1, 2**.

**Exercise** — A receiver restarts with the same key and forgets its counter. Can it distinguish a previously accepted command from a new one? It needs protected persistent freshness state or a securely established new session. Plan for counter exhaustion before wraparound.

This illustrates concepts related to AUTOSAR Secure Onboard Communication (SecOC). The lab uses a full 32-byte tag and an in-memory counter. It implements no AUTOSAR profile or CAN framing. A classical CAN frame carries at most eight data bytes, so the 39-byte example cannot fit in one.

## 6. Plan for power loss

Assume slot A holds confirmed version 7 and slot B receives version 8. A trial must pass a health check before confirmation. Fill in the expected boot target before reading the last column.

| Reset point | Evidence available | Expected behavior |
|---|---|---|
| Midway through writing B | A confirmed, B incomplete | Boot verified A |
| After B verification, before trial | A confirmed, B pending | Reverify B and start a bounded trial |
| B repeatedly resets before confirmation | Trial budget exhausted | Return to verified A while floor permits |
| After durable confirmation and floor advancement | B confirmed, floor 8 | Boot verified B or authorized recovery at version 8 or later |

**Capstone** — Explain why advancing the floor to 8 before the trial could strand the device. Specify how boot metadata survives a torn write and how an authorized recovery image stays available. Include a test that interrupts confirmation itself. A credible design can recover a consistent decision after every reset, including between metadata and counter writes.

Continue to the [hardware verification worksheet](FIELD.md).
